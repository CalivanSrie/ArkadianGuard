use crate::agent_adapter::setup;
use crate::agent_ops::{self, eval_with_text, store_rules_text, usable_rules_text, with_block};
use crate::agent_policy::{Decision, canonicalize};
use crate::agent_rules::{FLOOR_RULES, MAX_PATTERN_CHARS};
use crate::digest::sha256_hex_parts;
use crate::fsutil::now_unix_ms;
use crate::logs::{AgentRecord, AuditRecord};
use crate::ops::{Env, ErrorKind, OpError};
use crate::paths::WorkspaceRoot;
use crate::snapshot::workspace_id;
use serde::Serialize;

pub const MAX_LISTED: usize = 20;
const PLAN_ID_LEN: usize = 16;
const SELF_RULES: &[&str] = &[
    "RULE-SELF-POLICY-APPROVAL",
    "RULE-SELF-POLICY-EXPRESSION-APPROVAL",
    "RULE-SELF-POLICY-QUOTED-APPROVAL",
    "RULE-SELF-DATA-BLOCK",
    "RULE-AGENT-CONFIG-APPROVAL",
    "RULE-GIT-INTERNALS-APPROVAL",
    "RULE-IGNORE-FILE-APPROVAL",
];
const TEXT_DOES_NOT_PIN: &[&str] = &[
    "RULE-COMMAND-PATH-APPROVAL",
    "RULE-SHELL-EXPANSION-APPROVAL",
    "RULE-HIDDEN-COMMAND-APPROVAL",
];
const SHELL_TOOLS: &[&str] = &["Bash", "PowerShell"];
const FILE_ACTIONS: &[&str] = &["read_file", "write_file", "edit_file"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    Listed(usize),
    Call(String),
    Command(String),
    File { action: String, path: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct Asked {
    pub n: usize,
    pub time_ms: u64,
    pub tool: String,
    pub what: String,
    pub rule: Option<String>,
    pub call: Option<String>,
    pub not_rememberable: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AskedView {
    pub workspace_id: String,
    pub items: Vec<Asked>,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovePlan {
    pub plan_id: String,
    pub workspace_id: String,
    pub rule_line: String,
    pub action: String,
    pub target: String,
    pub now: Decision,
    pub now_rule: String,
    pub after: Decision,
    pub call: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Approved {
    pub plan: ApprovePlan,
    pub file: String,
    pub warnings: Vec<String>,
}

fn refusal(record: &AgentRecord) -> Option<String> {
    let rule = record.rule.as_deref().unwrap_or("");
    if record.decision.as_deref() != Some("REQUIRE_APPROVAL") {
        return Some("only an action that was asked about can be remembered".to_owned());
    }
    if rule.starts_with("ADAPTER-") || rule.starts_with("VAULT-") {
        return Some(format!(
            "{rule} guards against a leak or a change that cannot be undone, whatever the rules say — it always asks"
        ));
    }
    if FLOOR_RULES.contains(&rule) {
        return Some(format!(
            "{rule} never goes below asking (secret files · AI tools' login files · unclear paths)"
        ));
    }
    if TEXT_DOES_NOT_PIN.contains(&rule) {
        return Some(format!(
            "{rule}: the command names a protected or unclear path, or fills values in when it runs — the same text would not mean the same action every time"
        ));
    }
    if SELF_RULES.contains(&rule) {
        return Some(format!(
            "{rule} keeps the agent away from ArkadianGuard and its own settings"
        ));
    }
    if rule.starts_with("CUSTOM-") || rule.starts_with("LOCKED-") {
        return Some(format!(
            "{rule} is a rule of yours or of your administrator — change that rule instead"
        ));
    }
    if !record.exact {
        return Some(
            "the log holds this action shortened or with a secret hidden — type it with --command or --file".to_owned(),
        );
    }
    None
}

pub fn asked(env: &Env, root: &WorkspaceRoot) -> Result<AskedView, OpError> {
    setup(env, root)?;
    let wid = workspace_id(root);
    let (entries, unreadable) = crate::agent_service::agent_entries(env, &wid)?;
    let items = entries
        .into_iter()
        .rev()
        .filter(|(_, r)| r.event == "pre-tool" && r.decision.as_deref() == Some("REQUIRE_APPROVAL"))
        .take(MAX_LISTED)
        .enumerate()
        .map(|(i, (time_ms, r))| Asked {
            n: i + 1,
            time_ms,
            not_rememberable: refusal(&r),
            tool: r.tool,
            what: r.what,
            rule: r.rule,
            call: r.call.as_deref().and_then(clean_call),
        })
        .collect();
    Ok(AskedView {
        workspace_id: wid,
        items,
        unreadable,
    })
}

fn resolve(
    env: &Env,
    root: &WorkspaceRoot,
    pick: &Pick,
) -> Result<(String, String, Option<String>), OpError> {
    let refused = |m: String| OpError::new(ErrorKind::Refused, m);
    let file_action = |action: &str| {
        if FILE_ACTIONS.contains(&action) {
            Ok(())
        } else {
            Err(OpError::new(
                ErrorKind::Input,
                format!(
                    "--action {action:?} is not a file action — use one of: {}",
                    FILE_ACTIONS.join(", ")
                ),
            ))
        }
    };
    let record = match pick {
        Pick::Command(c) => return Ok((c.clone(), ".".to_owned(), None)),
        Pick::File { action, path } => {
            file_action(action)?;
            return Ok((action.clone(), path.clone(), None));
        }
        Pick::Listed(n) => {
            let wid = workspace_id(root);
            let (entries, _) = crate::agent_service::agent_entries(env, &wid)?;
            entries
                .into_iter()
                .rev()
                .filter(|(_, r)| {
                    r.event == "pre-tool" && r.decision.as_deref() == Some("REQUIRE_APPROVAL")
                })
                .take(MAX_LISTED)
                .nth(n.saturating_sub(1))
                .map(|(_, r)| r)
                .ok_or_else(|| {
                    OpError::new(
                        ErrorKind::NotFound,
                        format!("no asked action number {n} — see arkguard approve"),
                    )
                })?
        }
        Pick::Call(id) => {
            let wid = workspace_id(root);
            let (entries, _) = crate::agent_service::agent_entries(env, &wid)?;
            let mut same = entries
                .into_iter()
                .rev()
                .filter(|(_, r)| r.event == "pre-tool" && r.call.as_deref() == Some(id.as_str()));
            let found = same.next().map(|(_, r)| r).ok_or_else(|| {
                OpError::new(
                    ErrorKind::NotFound,
                    format!("no decision with call id {id}"),
                )
            })?;
            if same.any(|(_, r)| r.what != found.what || r.tool != found.tool) {
                return Err(refused(format!(
                    "call id {id} belongs to more than one action — type it with --command or --file"
                )));
            }
            found
        }
    };
    if let Some(why) = refusal(&record) {
        return Err(refused(why));
    }
    let call = record.call.as_deref().and_then(clean_call);
    if SHELL_TOOLS.contains(&record.tool.as_str()) {
        return Ok((record.what, ".".to_owned(), call));
    }
    let (action, target) = record
        .what
        .split_once(' ')
        .ok_or_else(|| refused("this log line does not name an action and a target".to_owned()))?;
    file_action(action)?;
    Ok((action.to_owned(), target.to_owned(), call))
}

pub fn clean_call(id: &str) -> Option<String> {
    (!id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
    .then(|| id.to_owned())
}

fn rule_line(root: &WorkspaceRoot, action: &str, target: &str) -> Result<String, OpError> {
    let refused = |m: &str| OpError::new(ErrorKind::Refused, m.to_owned());
    let pattern = if target == "." {
        if action.contains(['\n', '\r']) {
            return Err(refused("a command over several lines cannot be remembered"));
        }
        if !action.chars().all(|c| matches!(c, ' '..='~')) {
            return Err(refused(
                "this command holds hidden marks or letters outside plain ASCII, which can look like others on screen — it keeps asking",
            ));
        }
        format!("cmd:{}", action.trim())
    } else {
        let ws = agent_ops::workspace(root)?;
        let c = canonicalize(target, &ws);
        if c.is_url || c.ambiguous.is_some() {
            return Err(refused(
                "this target cannot be remembered as one exact file",
            ));
        }
        match ws.relative(&c.path) {
            Some(rel) if rel.contains('/') => rel.to_owned(),
            Some(_) => c.path.clone(),
            None => {
                return Err(refused(
                    "only files inside this workspace can be remembered",
                ));
            }
        }
    };
    if pattern
        .chars()
        .any(|c| c.is_control() || crate::text::is_hidden_char(c))
    {
        return Err(refused(
            "it holds hidden or control characters — the preview would not show what is stored",
        ));
    }
    if pattern.contains(['*', '?', '#']) {
        return Err(refused(
            "it holds * ? or # — as a rule that would mean more than this one action (or start a comment), so it is not remembered",
        ));
    }
    if pattern.chars().count() > MAX_PATTERN_CHARS {
        return Err(refused("it is longer than a rule may be"));
    }
    Ok(format!("AUDIT {pattern}"))
}

fn plan_id(wid: &str, rules_text: &str, line: &str) -> String {
    sha256_hex_parts(&[
        b"agent-approve",
        wid.as_bytes(),
        rules_text.as_bytes(),
        line.as_bytes(),
    ])[..PLAN_ID_LEN]
        .to_owned()
}

pub fn plan(env: &Env, root: &WorkspaceRoot, pick: &Pick) -> Result<ApprovePlan, OpError> {
    plan_on(env, root, pick).map(|(plan, _)| plan)
}

fn plan_on(env: &Env, root: &WorkspaceRoot, pick: &Pick) -> Result<(ApprovePlan, String), OpError> {
    setup(env, root)?;
    let wid = workspace_id(root);
    let (action, target, call) = resolve(env, root, pick)?;
    let current = usable_rules_text(env, &wid)?;
    let ws = agent_ops::workspace(root)?;
    for id in crate::agent_policy::matching_rule_ids(agent_ops::builtin()?, &ws, &action, &target) {
        if let Some(why) = refusal(&AgentRecord {
            decision: Some("REQUIRE_APPROVAL".to_owned()),
            rule: Some(id),
            exact: true,
            ..AgentRecord::default()
        }) {
            return Err(OpError::new(ErrorKind::Refused, why));
        }
    }
    let now = eval_with_text(root, &current, &action, &target)?;
    if now.decision != Decision::RequireApproval {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "today this is {} ({}) — only an action that is asked about can be remembered",
                now.decision, now.rule_id
            ),
        ));
    }
    if let Some(why) = refusal(&AgentRecord {
        decision: Some("REQUIRE_APPROVAL".to_owned()),
        rule: Some(now.rule_id.clone()),
        exact: true,
        ..AgentRecord::default()
    }) {
        return Err(OpError::new(ErrorKind::Refused, why));
    }
    let line = rule_line(root, &action, &target)?;
    let after_text = with_block(&current, &format!("{line}\n"));
    let after = eval_with_text(root, &after_text, &action, &target)?;
    let our_line = format!("CUSTOM-L{}", after_text.lines().count());
    if after.decision != Decision::AllowWithAudit || after.rule_id != our_line {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!(
                "remembering it would not change the answer by itself (it would still be {} · {}) — nothing is stored",
                after.decision, after.rule_id
            ),
        ));
    }
    Ok((
        ApprovePlan {
            plan_id: plan_id(&wid, &current, &line),
            workspace_id: wid,
            rule_line: line,
            action,
            target,
            now: now.decision,
            now_rule: now.rule_id,
            after: after.decision,
            call,
        },
        current,
    ))
}

fn when(ms: u64) -> String {
    let s = ms / 1000;
    format!(
        "{} {:02}:{:02} UTC",
        crate::logs::day_key(ms),
        (s / 3600) % 24,
        (s / 60) % 60
    )
}

pub fn confirm(
    env: &Env,
    root: &WorkspaceRoot,
    pick: &Pick,
    confirm: &str,
    interactive: bool,
) -> Result<Approved, OpError> {
    crate::ws_link::refuse_if_shared(env, root)?;
    if !interactive {
        return Err(OpError::new(
            ErrorKind::Refused,
            "a remembered approval is confirmed only at an interactive console — type the command yourself in your own terminal window (an AI agent's shell is not one)",
        ));
    }
    let (plan, current) = plan_on(env, root, pick)?;
    if plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match the preview (or your rules changed) — run the preview again",
        ));
    }
    let wid = plan.workspace_id.clone();
    let user = arkguard_winsec::user_sid().map_err(|e| {
        OpError::new(
            ErrorKind::Refused,
            format!("cannot tell which Windows account confirms this ({e}) — nothing is stored"),
        )
    })?;
    let now = now_unix_ms();
    let call_note = plan
        .call
        .as_deref()
        .map_or(String::new(), |c| format!(" · call {c}"));
    let place = match env.channel {
        crate::logs::Channel::Gui => "in the ArkadianGuard window",
        crate::logs::Channel::Cli => "at an interactive console",
    };
    let comment = format!(
        "# approved {} by {user} {place} · was {} {}{call_note}",
        when(now),
        plan.now,
        plan.now_rule,
    );
    let block = format!("{comment}\n{}\n", plan.rule_line);
    let text = with_block(&current, &block);
    let line_no = text.lines().count();
    let before =
        crate::agent_rules::parse_for_this_system(&current, crate::agent_policy::RuleSource::User)
            .map(|r| r.rules.len());
    let after =
        crate::agent_rules::parse_for_this_system(&text, crate::agent_policy::RuleSource::User);
    let fits = matches!((&before, &after), (Ok(b), Ok(a)) if a.rules.len() == b + 1
        && a.rules.last().is_some_and(|r| r.line == line_no));
    if !fits {
        return Err(OpError::new(
            ErrorKind::Internal,
            "the rule line could not be added cleanly — nothing is stored",
        ));
    }
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "agent-rule-approve".to_owned(),
            target: Some(wid.clone()),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: "started".to_owned(),
            detail: Some(format!(
                "line {line_no}: {} · was {} {} · confirmed by {user} {place}{call_note}",
                plan.rule_line, plan.now, plan.now_rule,
            )),
        },
    )
    .map_err(crate::ops::audit_before_write)?;
    let mut warnings = Vec::new();
    let file = match store_rules_text(env, &wid, &current, &text) {
        Ok(f) => f,
        Err(e) => {
            env.audit(
                AuditRecord {
                    action: "agent-rule-approve".to_owned(),
                    target: Some(wid),
                    input_hash: None,
                    policy_hash: None,
                    rules: Vec::new(),
                    result: "failed".to_owned(),
                    detail: Some(e.message.clone()),
                },
                &mut warnings,
            );
            return Err(e);
        }
    };
    env.audit(
        AuditRecord {
            action: "agent-rule-approve".to_owned(),
            target: Some(wid),
            input_hash: None,
            policy_hash: None,
            rules: Vec::new(),
            result: "stored".to_owned(),
            detail: Some(format!("line {line_no} · CUSTOM-L{line_no}")),
        },
        &mut warnings,
    );
    Ok(Approved {
        plan,
        file,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apr_2_hidden_characters_are_refused_for_a_file_too() {
        let dir = tempfile::tempdir().unwrap();
        let root = WorkspaceRoot::open(dir.path()).unwrap();
        for target in ["src/a\u{202E}b.txt", "src/a\u{3164}b.txt"] {
            assert_eq!(
                rule_line(&root, "read_file", target).unwrap_err().kind,
                ErrorKind::Refused,
                "{target}"
            );
        }
        assert!(rule_line(&root, "read_file", "src/a.txt").is_ok());
        for bad in [
            "npm install l\u{043E}dash",
            "npm\u{00A0}install",
            "npm\tinstall",
            "a\u{FE0F}b",
        ] {
            assert_eq!(
                rule_line(&root, bad, ".").unwrap_err().kind,
                ErrorKind::Refused,
                "{bad}"
            );
        }
        assert!(rule_line(&root, "npm install lodash", ".").is_ok());
    }
}
