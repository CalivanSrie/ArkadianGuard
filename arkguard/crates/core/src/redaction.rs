use crate::appdirs::{AppDirs, display_path};
use crate::digest::sha256_hex;
use crate::fsutil::write_atomic;
use crate::logs::AuditRecord;
use crate::ops::{Env, ErrorKind, OpError};
use crate::secrets::{Category, SecretRules, Tier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

const FILE: &str = "redaction.toml";
const MAX_FILE_BYTES: u64 = 16 * 1024;
const PLAN_ID_LEN: usize = 16;

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    rules: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub off: HashSet<String>,
    pub file: PathBuf,
    pub problems: Vec<String>,
}

fn path(dirs: &AppDirs) -> PathBuf {
    dirs.config.join(FILE)
}

fn read_text(file: &std::path::Path) -> Result<Option<String>, String> {
    use std::io::Read;
    let f = match std::fs::File::open(file) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut bytes = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("over {} KB", MAX_FILE_BYTES / 1024));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "not UTF-8 text".to_owned())
}

fn rules() -> Result<&'static SecretRules, OpError> {
    SecretRules::builtin().map_err(|e| {
        OpError::new(
            ErrorKind::Internal,
            format!("built-in secret rules are damaged: {e} — reinstall the program"),
        )
    })
}

fn can_turn_off(rules: &SecretRules, id: &str) -> Option<bool> {
    rules
        .content_rules()
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.category != Category::Secret)
}

fn parse(rules: &SecretRules, text: &str) -> Result<HashSet<String>, Vec<String>> {
    let raw: RawFile = toml::from_str(text).map_err(|e| vec![format!("cannot read it: {e}")])?;
    let mut off = HashSet::new();
    let mut problems = Vec::new();
    for (id, value) in raw.rules {
        match (can_turn_off(rules, &id), value.as_str()) {
            (None, _) => problems.push(format!("{id}: no such rule (see arkguard redaction)")),
            (Some(false), _) => problems.push(format!("{id}: a secret rule cannot be turned off")),
            (Some(true), "off") => {
                off.insert(id);
            }
            (Some(true), "on") => {}
            (Some(true), other) => {
                problems.push(format!("{id}: {other:?} — write \"on\" or \"off\""))
            }
        }
    }
    if problems.is_empty() {
        Ok(off)
    } else {
        Err(problems)
    }
}

pub fn load(dirs: &AppDirs) -> Settings {
    let file = path(dirs);
    let mut s = Settings {
        file: file.clone(),
        ..Settings::default()
    };
    let text = match read_text(&file) {
        Ok(None) => return s,
        Ok(Some(t)) => t,
        Err(e) => {
            s.problems
                .push(format!("cannot read {}: {e}", display_path(&file)));
            return s;
        }
    };
    match rules().map(|r| parse(r, &text)) {
        Ok(Ok(off)) => s.off = off,
        Ok(Err(p)) => s.problems = p,
        Err(e) => s.problems.push(e.message),
    }
    s
}

pub fn warning(s: &Settings) -> Option<String> {
    (!s.problems.is_empty()).then(|| {
        format!(
            "your redaction settings in {} are not used (every rule stays on): {}",
            display_path(&s.file),
            s.problems.join(" · ")
        )
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleState {
    pub id: String,
    pub category: Category,
    pub tier: Tier,
    pub on: bool,
    pub can_turn_off: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactionView {
    pub file: String,
    pub rules: Vec<RuleState>,
    pub problems: Vec<String>,
}

pub fn show(env: &Env) -> Result<RedactionView, OpError> {
    let rules = rules()?;
    let s = load(&env.dirs);
    let mut list: Vec<RuleState> = rules
        .content_rules()
        .iter()
        .map(|r| RuleState {
            id: r.id.clone(),
            category: r.category,
            tier: r.tier,
            on: !s.off.contains(&r.id),
            can_turn_off: r.category != Category::Secret,
        })
        .collect();
    for id in [crate::labels::KEY_VALUE_RULE, crate::labels::LABEL_RULE] {
        list.push(RuleState {
            id: id.to_owned(),
            category: Category::Secret,
            tier: if id == crate::labels::LABEL_RULE {
                Tier::Loose
            } else {
                Tier::Strict
            },
            on: true,
            can_turn_off: false,
        });
    }
    Ok(RedactionView {
        file: display_path(&s.file),
        rules: list,
        problems: s.problems,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SetPlan {
    pub plan_id: String,
    pub rule: String,
    pub on: bool,
    pub text: String,
    pub file: String,
}

pub fn set_plan(env: &Env, rule: &str, on: bool) -> Result<SetPlan, OpError> {
    let rules = rules()?;
    match can_turn_off(rules, rule) {
        None => {
            return Err(OpError::new(
                ErrorKind::NotFound,
                format!("no rule {rule:?} — see arkguard redaction"),
            ));
        }
        Some(false) => {
            return Err(OpError::new(
                ErrorKind::Refused,
                format!("{rule} hides secrets — it cannot be turned off"),
            ));
        }
        Some(true) => {}
    }
    let s = load(&env.dirs);
    if let Some(w) = warning(&s) {
        return Err(OpError::new(
            ErrorKind::Refused,
            format!("{w} — fix or delete the file first"),
        ));
    }
    let mut off = s.off;
    if on {
        off.remove(rule);
    } else {
        off.insert(rule.to_owned());
    }
    let mut ids: Vec<&String> = off.iter().collect();
    ids.sort();
    let mut text = "# ArkadianGuard redaction settings — personal data and machine identifiers only (secrets always stay hidden)\n[rules]\n".to_owned();
    for id in ids {
        text.push_str(&format!("{id} = \"off\"\n"));
    }
    Ok(SetPlan {
        plan_id: sha256_hex(format!("redaction\n{text}").as_bytes())[..PLAN_ID_LEN].to_owned(),
        rule: rule.to_owned(),
        on,
        text,
        file: display_path(&s.file),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct SetDone {
    pub plan: SetPlan,
    pub warnings: Vec<String>,
}

pub fn set(env: &Env, rule: &str, on: bool, confirm: &str) -> Result<SetDone, OpError> {
    let plan = set_plan(env, rule, on)?;
    if plan.plan_id != confirm {
        return Err(OpError::new(
            ErrorKind::Changed,
            "the confirmation does not match the preview (or the settings changed) — run the preview again",
        ));
    }
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "redaction-rule".to_owned(),
            target: Some(rule.to_owned()),
            input_hash: Some(sha256_hex(plan.text.as_bytes())),
            policy_hash: None,
            rules: Vec::new(),
            result: if on { "on" } else { "off" }.to_owned(),
            detail: None,
        },
    )
    .map_err(crate::ops::audit_before_write)?;
    let file = path(&env.dirs);
    std::fs::create_dir_all(&env.dirs.config)
        .and_then(|()| write_atomic(&file, plan.text.as_bytes()))
        .map_err(|e| {
            OpError::new(
                ErrorKind::Storage,
                format!("cannot write {}: {e}", display_path(&file)),
            )
        })?;
    Ok(SetDone {
        plan,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::tests::setup;

    #[test]
    fn red_3_personal_rules_turn_off_secret_rules_never() {
        let s = setup();
        let env = &s.env;
        assert!(load(&env.dirs).off.is_empty());
        assert_eq!(
            set_plan(env, "github-token", false).unwrap_err().kind,
            ErrorKind::Refused
        );
        assert_eq!(
            set_plan(env, "nope", false).unwrap_err().kind,
            ErrorKind::NotFound
        );
        let p = set_plan(env, "email-address", false).unwrap();
        assert!(!path(&env.dirs).exists(), "the preview writes nothing");
        assert_eq!(
            set(env, "email-address", false, "x").unwrap_err().kind,
            ErrorKind::Changed
        );
        set(env, "email-address", false, &p.plan_id).unwrap();
        let loaded = load(&env.dirs);
        assert!(loaded.off.contains("email-address") && loaded.problems.is_empty());
        let rules = SecretRules::builtin().unwrap();
        let text = "mail somchai.fake@arkguard-fake.co.th token ghp_ARKGUARDFAKE0123456789abcdefghijklmnop";
        let ids: Vec<String> = rules
            .scan_level(text, Tier::Strict, &loaded.off)
            .findings
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(ids, ["github-token"]);
        std::fs::write(
            path(&env.dirs),
            "[rules]\ngithub-token = \"off\"\nemail-address = \"off\"\n",
        )
        .unwrap();
        let broken = load(&env.dirs);
        assert!(
            broken.off.is_empty() && warning(&broken).unwrap().contains("cannot be turned off")
        );
        let audit: String = std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap_or_default())
            .collect();
        assert!(audit.contains("redaction-rule"));
    }
}
