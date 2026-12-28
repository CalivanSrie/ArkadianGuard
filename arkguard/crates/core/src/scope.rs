use crate::changes::{ChangeItem, ChangeKind, ChangeSet};
use crate::paths::SafePath;
use crate::secrets::{SecretRules, Severity};
use globset::{Glob, GlobBuilder, GlobMatcher, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;

const BUILTIN_CRITICAL: &str = include_str!("../rules/critical.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EditKind {
    Add,
    Modify,
    Delete,
    Rename,
}

impl EditKind {
    fn parse(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "add" => Some(EditKind::Add),
            "modify" => Some(EditKind::Modify),
            "delete" => Some(EditKind::Delete),
            "rename" => Some(EditKind::Rename),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            EditKind::Add => "adding files",
            EditKind::Modify => "editing files",
            EditKind::Delete => "deleting files",
            EditKind::Rename => "renaming files",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    BadSpec { spec: String, detail: String },
    Rules { detail: String },
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeError::BadSpec { spec, detail } => write!(f, "invalid scope {spec:?}: {detail}"),
            ScopeError::Rules { detail } => write!(f, "invalid critical file rules: {detail}"),
        }
    }
}

impl std::error::Error for ScopeError {}

pub(crate) fn compile_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(true)
        .build()
}

#[derive(Debug, Clone)]
struct ScopeRule {
    spec: String,
    matcher: GlobMatcher,
    kinds: Vec<EditKind>,
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    rules: Vec<ScopeRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Allowance {
    Allowed,
    WrongKind,
    NotCovered,
}

impl Scope {
    pub fn empty() -> Self {
        Scope::default()
    }

    pub fn parse(specs: &[String]) -> Result<Self, ScopeError> {
        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            let bad = |detail: &str| ScopeError::BadSpec {
                spec: spec.clone(),
                detail: detail.to_owned(),
            };
            let (pattern, kinds) = match spec.split_once(':') {
                Some((pattern, kinds)) => {
                    let parsed: Option<Vec<EditKind>> =
                        kinds.split(',').map(EditKind::parse).collect();
                    (
                        pattern,
                        parsed.ok_or_else(|| {
                            bad("the change kind must be add, modify, delete or rename")
                        })?,
                    )
                }
                None => (spec.as_str(), vec![EditKind::Add, EditKind::Modify]),
            };
            let pattern = pattern.trim().replace('\\', "/");
            if pattern.is_empty() || pattern.starts_with('/') || pattern.contains("..") {
                return Err(bad(
                    "must be a relative glob inside the workspace (no leading / and no ..)",
                ));
            }
            let matcher = compile_glob(&pattern)
                .map_err(|e| bad(&e.to_string()))?
                .compile_matcher();
            rules.push(ScopeRule {
                spec: spec.clone(),
                matcher,
                kinds,
            });
        }
        Ok(Scope { rules })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn specs(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.spec.as_str()).collect()
    }

    fn check(&self, path: &SafePath, kind: EditKind) -> Allowance {
        let mut covered = false;
        for rule in &self.rules {
            if rule.matcher.is_match(path.as_str()) {
                if rule.kinds.contains(&kind) {
                    return Allowance::Allowed;
                }
                covered = true;
            }
        }
        if covered {
            Allowance::WrongKind
        } else {
            Allowance::NotCovered
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCritical {
    version: u32,
    critical: Vec<RawCriticalRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCriticalRule {
    id: String,
    severity: Severity,
    globs: Vec<String>,
}

#[derive(Debug)]
pub struct CriticalRule {
    pub id: String,
    pub severity: Severity,
    pub globs: Vec<String>,
    set: GlobSet,
}

#[derive(Debug)]
pub struct CriticalRules {
    pub version: u32,
    rules: Vec<CriticalRule>,
}

impl CriticalRules {
    pub fn builtin() -> Result<&'static CriticalRules, &'static ScopeError> {
        static BUILTIN: OnceLock<Result<CriticalRules, ScopeError>> = OnceLock::new();
        BUILTIN
            .get_or_init(|| CriticalRules::from_toml(BUILTIN_CRITICAL))
            .as_ref()
    }

    pub fn from_toml(source: &str) -> Result<Self, ScopeError> {
        let raw: RawCritical = toml::from_str(source).map_err(|e| ScopeError::Rules {
            detail: e.to_string(),
        })?;
        if raw.version == 0 {
            return Err(ScopeError::Rules {
                detail: "version must start at 1".to_owned(),
            });
        }
        let mut ids = HashSet::new();
        let mut rules = Vec::with_capacity(raw.critical.len());
        for rule in raw.critical {
            if !ids.insert(rule.id.clone()) || rule.globs.is_empty() {
                return Err(ScopeError::Rules {
                    detail: format!("{}: duplicate id or no glob", rule.id),
                });
            }
            let mut builder = GlobSetBuilder::new();
            for pattern in &rule.globs {
                builder.add(compile_glob(pattern).map_err(|e| ScopeError::Rules {
                    detail: format!("{}: {e}", rule.id),
                })?);
            }
            let set = builder.build().map_err(|e| ScopeError::Rules {
                detail: format!("{}: {e}", rule.id),
            })?;
            rules.push(CriticalRule {
                id: rule.id,
                severity: rule.severity,
                globs: rule.globs,
                set,
            });
        }
        Ok(CriticalRules {
            version: raw.version,
            rules,
        })
    }

    pub fn rules(&self) -> &[CriticalRule] {
        &self.rules
    }

    pub fn matching(&self, path: &SafePath) -> Vec<&CriticalRule> {
        self.rules
            .iter()
            .filter(|r| r.set.is_match(path.as_str()))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "class", rename_all = "kebab-case")]
pub enum ScopeClass {
    InScope,
    RequiredExtension { reason: String },
    OutOfScope,
    Blocked { reasons: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeDecision {
    pub path: SafePath,
    pub class: ScopeClass,
    pub critical: Vec<String>,
    pub sensitive: Option<String>,
}

fn edits(item: &ChangeItem) -> Vec<(SafePath, EditKind)> {
    match &item.change {
        ChangeKind::Added => vec![(item.path.clone(), EditKind::Add)],
        ChangeKind::Modified => vec![(item.path.clone(), EditKind::Modify)],
        ChangeKind::Deleted => vec![(item.path.clone(), EditKind::Delete)],
        ChangeKind::Renamed { from } => vec![
            (from.clone(), EditKind::Rename),
            (item.path.clone(), EditKind::Rename),
        ],
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn stem(path: &SafePath) -> String {
    let name = path.file_name().to_lowercase();
    name.split('.').next().unwrap_or(&name).to_owned()
}

fn near(path: &SafePath, in_scope: &[SafePath]) -> Option<String> {
    let dir = parent(path.as_str());
    if let Some(p) = in_scope
        .iter()
        .find(|p| parent(p.as_str()).eq_ignore_ascii_case(dir))
    {
        return Some(format!("in the same folder as {p}, which is in scope"));
    }
    let lower = path.as_str().to_lowercase();
    if lower.contains("test") || lower.contains("spec") {
        let name = path.file_name().to_lowercase();
        if let Some(p) = in_scope.iter().find(|p| {
            let s = stem(p);
            s.len() >= 3 && name.contains(&s)
        }) {
            return Some(format!("probably the test of {p}, which is in scope"));
        }
    }
    None
}

fn unindexed_dir<'a>(path: &'a SafePath, secrets: &SecretRules) -> Option<&'a str> {
    let parts: Vec<&str> = path.as_str().split('/').collect();
    parts[..parts.len().saturating_sub(1)]
        .iter()
        .find(|part| {
            secrets
                .secret_dirs()
                .iter()
                .chain(secrets.dependency_dirs())
                .any(|dir| dir.eq_ignore_ascii_case(part))
        })
        .copied()
}

pub fn classify(
    changes: &ChangeSet,
    scope: &Scope,
    critical: &CriticalRules,
    secrets: &SecretRules,
) -> Vec<ScopeDecision> {
    let in_scope: Vec<SafePath> = changes
        .items
        .iter()
        .filter(|item| {
            edits(item)
                .iter()
                .all(|(p, k)| scope.check(p, *k) == Allowance::Allowed)
        })
        .map(|item| item.path.clone())
        .collect();
    changes
        .items
        .iter()
        .map(|item| {
            let edits = edits(item);
            let paths: Vec<&SafePath> = edits.iter().map(|(p, _)| p).collect();
            let sensitive = paths
                .iter()
                .find_map(|p| secrets.classify_name(p.file_name()))
                .map(|rule| rule.id.clone());
            let mut critical_ids: Vec<String> = paths
                .iter()
                .flat_map(|p| critical.matching(p))
                .map(|r| r.id.clone())
                .collect();
            critical_ids.sort();
            critical_ids.dedup();
            let worst = edits
                .iter()
                .map(|(p, k)| (scope.check(p, *k), *k))
                .max_by_key(|(allowance, _)| *allowance);
            let hidden_dir = paths.iter().find_map(|p| unindexed_dir(p, secrets));
            let class = if let Some(rule) = &sensitive {
                ScopeClass::Blocked {
                    reasons: vec![format!("sensitive file ({rule}) — AI may not change it")],
                }
            } else if let Some(dir) = hidden_dir {
                ScopeClass::Blocked {
                    reasons: vec![format!(
                        "inside folder {dir}, which ArkadianGuard neither reads nor snapshots — cannot be rolled back, so AI may not change it"
                    )],
                }
            } else {
                match worst {
                    Some((Allowance::NotCovered, _)) if !critical_ids.is_empty() => {
                        ScopeClass::Blocked {
                            reasons: vec![format!(
                                "out of scope and a critical file ({})",
                                critical_ids.join(", ")
                            )],
                        }
                    }
                    Some((Allowance::NotCovered, _)) => match near(&item.path, &in_scope) {
                        Some(reason) => ScopeClass::RequiredExtension { reason },
                        None => ScopeClass::OutOfScope,
                    },
                    Some((Allowance::WrongKind, kind)) => ScopeClass::RequiredExtension {
                        reason: format!("the scope does not allow {} here", kind.label()),
                    },
                    _ => ScopeClass::InScope,
                }
            };
            ScopeDecision {
                path: item.path.clone(),
                class,
                critical: critical_ids,
                sensitive,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::{ChangeSource, Content, ItemStatus};

    fn item(path: &str, change: ChangeKind) -> ChangeItem {
        ChangeItem {
            path: SafePath::parse(path).unwrap(),
            change,
            status: ItemStatus::Extracted,
            lines_added: 0,
            lines_removed: 0,
            old: Content::Absent,
            new: Content::Absent,
            added: Vec::new(),
            removed: Vec::new(),
        }
    }

    fn set(items: Vec<ChangeItem>) -> ChangeSet {
        ChangeSet {
            id: "test".into(),
            source: ChangeSource::Patch {
                sha256: String::new(),
            },
            items,
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        }
    }

    fn scope(specs: &[&str]) -> Scope {
        Scope::parse(&specs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    fn classes(changes: &ChangeSet, scope: &Scope) -> Vec<(String, ScopeClass)> {
        classify(
            changes,
            scope,
            CriticalRules::builtin().unwrap(),
            SecretRules::builtin().unwrap(),
        )
        .into_iter()
        .map(|d| (d.path.as_str().to_owned(), d.class))
        .collect()
    }

    #[test]
    fn scp_1_scope_spec_validation() {
        assert!(
            Scope::parse(&[
                "src/**".into(),
                "docs/*.md:add".into(),
                "x/**:modify,delete,rename".into()
            ])
            .is_ok()
        );
        for bad in ["../x", "/abs/**", "src/**:explode", "src/[", "", "src/**:"] {
            assert!(Scope::parse(&[bad.to_owned()]).is_err(), "{bad}");
        }
    }

    #[test]
    fn scp_2_classifies_in_out_extension_and_blocked() {
        let changes = set(vec![
            item("src/app.py", ChangeKind::Modified),
            item("src/helper.py", ChangeKind::Added),
            item("src/old.py", ChangeKind::Deleted),
            item("tests/test_app.py", ChangeKind::Modified),
            item("README.md", ChangeKind::Modified),
            item(".github/workflows/ci.yml", ChangeKind::Modified),
            item("src/.env", ChangeKind::Modified),
        ]);
        let got = classes(&changes, &scope(&["src/*.py"]));
        let find = |p: &str| {
            got.iter()
                .find(|(path, _)| path == p)
                .map(|(_, c)| c.clone())
                .unwrap()
        };
        assert_eq!(find("src/app.py"), ScopeClass::InScope);
        assert_eq!(find("src/helper.py"), ScopeClass::InScope);
        assert!(
            matches!(find("src/old.py"), ScopeClass::RequiredExtension { reason } if reason.contains("deleting files"))
        );
        assert!(
            matches!(find("tests/test_app.py"), ScopeClass::RequiredExtension { reason } if reason.contains("test"))
        );
        assert_eq!(find("README.md"), ScopeClass::OutOfScope);
        assert!(matches!(
            find(".github/workflows/ci.yml"),
            ScopeClass::Blocked { .. }
        ));
        assert!(
            matches!(find("src/.env"), ScopeClass::Blocked { reasons } if reasons[0].contains("sensitive"))
        );
    }

    #[test]
    fn sbx_2_paths_in_unindexed_folders_are_blocked_even_in_scope() {
        let changes = set(vec![
            item(".git/hooks/pre-commit", ChangeKind::Added),
            item("web/NODE_MODULES/x/index.js", ChangeKind::Modified),
            item("src/git/x.py", ChangeKind::Modified),
            item("src/.gitignore", ChangeKind::Modified),
        ]);
        let got = classes(&changes, &scope(&["**"]));
        let find = |p: &str| got.iter().find(|(path, _)| path == p).unwrap().1.clone();
        assert!(
            matches!(find(".git/hooks/pre-commit"), ScopeClass::Blocked { reasons } if reasons[0].contains(".git"))
        );
        assert!(matches!(
            find("web/NODE_MODULES/x/index.js"),
            ScopeClass::Blocked { .. }
        ));
        assert_eq!(find("src/git/x.py"), ScopeClass::InScope);
        assert_eq!(find("src/.gitignore"), ScopeClass::InScope);
    }

    #[test]
    fn scp_1_empty_scope_puts_everything_out_of_scope() {
        let changes = set(vec![
            item("src/app.py", ChangeKind::Modified),
            item("package.json", ChangeKind::Modified),
        ]);
        let got = classes(&changes, &Scope::empty());
        let find = |p: &str| {
            got.iter()
                .find(|(path, _)| path == p)
                .map(|(_, c)| c.clone())
                .unwrap()
        };
        assert_eq!(find("src/app.py"), ScopeClass::OutOfScope);
        assert_eq!(
            find("package.json"),
            ScopeClass::Blocked {
                reasons: vec!["out of scope and a critical file (dependency-manifest)".into()]
            }
        );
    }

    #[test]
    fn scp_3_critical_files_in_scope_are_still_flagged() {
        let changes = set(vec![item("package.json", ChangeKind::Modified)]);
        let decisions = classify(
            &changes,
            &scope(&["**"]),
            CriticalRules::builtin().unwrap(),
            SecretRules::builtin().unwrap(),
        );
        assert_eq!(decisions[0].class, ScopeClass::InScope);
        assert_eq!(decisions[0].critical, ["dependency-manifest"]);
    }

    #[test]
    fn scp_3_antigravity_agent_files_are_ai_instructions() {
        let flagged = [
            ".agent/workflows/deploy.md",
            "sub/.agent/rules/r.md",
            ".agents/skills/s/SKILL.md",
            ".gemini/antigravity/transcript.jsonl",
            "GEMINI.md",
            "AGENTS.md",
            "mcp_config.json",
        ];
        let plain = ["src/agent/mod.rs", "docs/agent.md", ".agentrc"];
        let changes = set(flagged
            .iter()
            .chain(plain.iter())
            .map(|p| item(p, ChangeKind::Modified))
            .collect());
        let decisions = classify(
            &changes,
            &scope(&["**"]),
            CriticalRules::builtin().unwrap(),
            SecretRules::builtin().unwrap(),
        );
        for decision in &decisions {
            let path = decision.path.as_str();
            if flagged.contains(&path) {
                assert_eq!(decision.critical, ["ai-instructions"], "{path}");
            } else {
                assert!(decision.critical.is_empty(), "{path}");
            }
        }
        assert_eq!(decisions.len(), flagged.len() + plain.len());
    }

    #[test]
    fn renames_need_rename_permission_on_both_sides() {
        let changes = set(vec![item(
            "src/new.py",
            ChangeKind::Renamed {
                from: SafePath::parse("src/old.py").unwrap(),
            },
        )]);
        assert!(matches!(
            classes(&changes, &scope(&["src/*.py"]))[0].1,
            ScopeClass::RequiredExtension { .. }
        ));
        assert_eq!(
            classes(&changes, &scope(&["src/*.py:rename"]))[0].1,
            ScopeClass::InScope
        );
    }

    const CRITICAL_CASES: &[(&str, &str, &str)] = &[
        (
            "ai-instructions",
            "sub/.cursor/rules/x.mdc",
            "docs/agent-notes.md",
        ),
        (
            "ci-cd",
            ".github/workflows/ci.yml",
            ".github/ISSUE_TEMPLATE/bug.md",
        ),
        (
            "dependency-manifest",
            "backend/requirements-dev.txt",
            "src/package_utils.py",
        ),
        ("build-script", "scripts/deploy.sh", "src/builder.rs"),
        ("installer", "setup.py", "src/installer_ui.ts"),
        ("git-hooks", ".husky/pre-commit", "docs/hooks.md"),
        ("ide-tasks", ".vscode/tasks.json", ".vscode/extensions.json"),
        ("auth", "src/auth/login.ts", "src/author.ts"),
        ("config", "config/database.yml", "src/configure.rs"),
        (
            "arkguard-policy",
            ".arkguard/policy.toml",
            "docs/arkguard.md",
        ),
    ];

    #[test]
    fn tst_1_every_critical_group_matches_and_misses() {
        let rules = CriticalRules::builtin().unwrap();
        for rule in rules.rules() {
            assert!(
                CRITICAL_CASES.iter().any(|(id, _, _)| *id == rule.id),
                "critical file group {} has no test yet (TST-1)",
                rule.id
            );
        }
        for (id, yes, no) in CRITICAL_CASES {
            let ids = |p: &str| -> Vec<String> {
                rules
                    .matching(&SafePath::parse(p).unwrap())
                    .iter()
                    .map(|r| r.id.clone())
                    .collect()
            };
            assert!(ids(yes).iter().any(|r| r == id), "{id} must match {yes}");
            assert!(!ids(no).iter().any(|r| r == id), "{id} must not match {no}");
        }
        for root_file in ["AGENTS.md", "CLAUDE.md", "Cargo.toml", "Makefile"] {
            assert!(
                !rules
                    .matching(&SafePath::parse(root_file).unwrap())
                    .is_empty(),
                "{root_file}"
            );
        }
    }

    #[test]
    fn pol_3_bad_critical_rule_files_are_rejected() {
        assert!(CriticalRules::from_toml("version = 1\ncritical = []\ntypo = 1\n").is_err());
        assert!(
            CriticalRules::from_toml(
                "version = 1\n[[critical]]\nid = \"a\"\nseverity = \"high\"\nglobs = [\"[\"]\n"
            )
            .is_err()
        );
        assert!(
            CriticalRules::from_toml(
                "version = 1\n[[critical]]\nid = \"a\"\nseverity = \"high\"\nglobs = []\n"
            )
            .is_err()
        );
    }
}
