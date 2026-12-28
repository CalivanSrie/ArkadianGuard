use crate::appdirs::AppDirs;
use crate::changes::PatchLimits;
use crate::deps::Ecosystem;
use crate::digest::sha256_hex;
use crate::guards::{BlastLimits, RuleInfo};
use crate::secrets::Severity;
use crate::text::{Decoded, decode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

pub const SCHEMA_VERSION: i64 = 1;
pub const MAX_POLICY_BYTES: u64 = 64 * 1024;
pub const STRUCTURAL_CHECKS: &[&str] = &["integrity", "scope"];

pub const FLOORS: &[(&str, &str)] = &[
    ("IO-3", "never run text or commands from the AI itself"),
    (
        "DAT-1",
        "never keep raw secrets in logs, reports or history",
    ),
    ("ARC-3", "no network code in the engine"),
    ("SBX-2", "snapshot before every real file change"),
    ("ETH-4", "always say when the policy weakens protection"),
    (
        "POL-2",
        "integrity / scope rules cannot be adjusted · high/critical rules can be lowered to yellow at most",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Info,
    Yellow,
    Red,
}

impl Level {
    pub fn from_severity(severity: Severity) -> Level {
        match severity {
            Severity::Critical | Severity::High => Level::Red,
            Severity::Medium => Level::Yellow,
            Severity::Low => Level::Info,
        }
    }

    pub fn floor_for(severity: Severity) -> Level {
        if severity >= Severity::High {
            Level::Yellow
        } else {
            Level::Info
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Yellow => "yellow",
            Level::Red => "red",
        }
    }

    fn parse(value: &str) -> Option<Level> {
        match value {
            "info" => Some(Level::Info),
            "yellow" => Some(Level::Yellow),
            "red" => Some(Level::Red),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub blast_max_files: usize,
    pub blast_max_lines: usize,
    pub reformat_min_lines: usize,
    pub patch_max_bytes: usize,
    pub patch_max_files: usize,
    pub file_max_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let blast = BlastLimits::default();
        let patch = PatchLimits::default();
        Limits {
            blast_max_files: blast.max_files,
            blast_max_lines: blast.max_lines,
            reformat_min_lines: blast.reformat_min_lines,
            patch_max_bytes: patch.max_patch_bytes,
            patch_max_files: patch.max_files,
            file_max_bytes: patch.max_file_bytes,
        }
    }
}

impl Limits {
    pub fn blast(&self) -> BlastLimits {
        BlastLimits {
            max_files: self.blast_max_files,
            max_lines: self.blast_max_lines,
            reformat_min_lines: self.reformat_min_lines,
        }
    }

    pub fn patch(&self) -> PatchLimits {
        PatchLimits {
            max_patch_bytes: self.patch_max_bytes,
            max_files: self.patch_max_files,
            max_file_bytes: self.file_max_bytes,
        }
    }
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

struct LimitSpec {
    key: &'static str,
    min: u64,
    max: u64,
    higher_reduces: bool,
    get: fn(&Limits) -> u64,
    set: fn(&mut Limits, u64),
}

const MIB: u64 = 1024 * 1024;
const LIMIT_SPECS: &[LimitSpec] = &[
    LimitSpec {
        key: "blast_max_files",
        min: 1,
        max: 10_000,
        higher_reduces: true,
        get: |l| l.blast_max_files as u64,
        set: |l, v| l.blast_max_files = to_usize(v),
    },
    LimitSpec {
        key: "blast_max_lines",
        min: 1,
        max: 1_000_000,
        higher_reduces: true,
        get: |l| l.blast_max_lines as u64,
        set: |l, v| l.blast_max_lines = to_usize(v),
    },
    LimitSpec {
        key: "reformat_min_lines",
        min: 1,
        max: 100_000,
        higher_reduces: true,
        get: |l| l.reformat_min_lines as u64,
        set: |l, v| l.reformat_min_lines = to_usize(v),
    },
    LimitSpec {
        key: "patch_max_bytes",
        min: 1024,
        max: 64 * MIB,
        higher_reduces: false,
        get: |l| l.patch_max_bytes as u64,
        set: |l, v| l.patch_max_bytes = to_usize(v),
    },
    LimitSpec {
        key: "patch_max_files",
        min: 1,
        max: 10_000,
        higher_reduces: false,
        get: |l| l.patch_max_files as u64,
        set: |l, v| l.patch_max_files = to_usize(v),
    },
    LimitSpec {
        key: "file_max_bytes",
        min: 1024,
        max: 64 * MIB,
        higher_reduces: false,
        get: |l| l.file_max_bytes,
        set: |l, v| l.file_max_bytes = v,
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: i64,
    pub rules: BTreeMap<String, Level>,
    pub limits: Limits,
    pub deps_allow: BTreeSet<String>,
}

impl Policy {
    pub fn builtin() -> Policy {
        Policy {
            version: SCHEMA_VERSION,
            rules: BTreeMap::new(),
            limits: Limits::default(),
            deps_allow: BTreeSet::new(),
        }
    }

    pub fn level_for(&self, check: &str, rule: &str) -> Option<Level> {
        self.rules.get(&format!("{check}/{rule}")).copied()
    }

    pub fn canonical(&self) -> String {
        let mut out = format!("arkguard-policy {}\n", self.version);
        for (key, level) in &self.rules {
            out.push_str(&format!("rule {key} = {}\n", level.as_str()));
        }
        for spec in LIMIT_SPECS {
            out.push_str(&format!(
                "limit {} = {}\n",
                spec.key,
                (spec.get)(&self.limits)
            ));
        }
        for entry in &self.deps_allow {
            out.push_str(&format!("allow {entry}\n"));
        }
        out
    }

    pub fn hash(&self) -> String {
        sha256_hex(self.canonical().as_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerKind {
    Builtin,
    User,
    Workspace,
}

impl LayerKind {
    fn label(self) -> &'static str {
        match self {
            LayerKind::Builtin => "built-in",
            LayerKind::User => "user",
            LayerKind::Workspace => "workspace",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PolicyIssue {
    Invalid { layer: LayerKind, detail: String },
    UnknownKey { layer: LayerKind, key: String },
}

impl PolicyIssue {
    pub fn event(&self) -> &'static str {
        match self {
            PolicyIssue::Invalid { .. } => "policy-invalid",
            PolicyIssue::UnknownKey { .. } => "unknown-config-key",
        }
    }

    pub fn message(&self) -> String {
        match self {
            PolicyIssue::Invalid { layer, detail } => format!(
                "policy layer {} cannot be used at all: {detail} — the stricter values are used instead · fix the file and check again",
                layer.label()
            ),
            PolicyIssue::UnknownKey { layer, key } => format!(
                "policy layer {} has an unknown key \"{key}\" — it has no effect · check the spelling",
                layer.label()
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reduction {
    pub key: String,
    pub from: String,
    pub to: String,
    pub layer: LayerKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerStatus {
    Absent,
    Applied,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayerInfo {
    pub layer: LayerKind,
    pub status: LayerStatus,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerSource {
    Absent,
    Text(String),
    Unreadable(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedPolicy {
    pub policy: Policy,
    pub hash: String,
    pub layers: Vec<LayerInfo>,
    pub issues: Vec<PolicyIssue>,
    pub reductions: Vec<Reduction>,
}

#[derive(Default)]
struct Layer {
    rules: BTreeMap<String, Level>,
    limits: Vec<(&'static LimitSpec, u64)>,
    deps_allow: BTreeSet<String>,
}

const MAX_ALLOW_NAME: usize = 214;

fn parse_allow_entry(entry: &str) -> Result<String, String> {
    let (eco, name) = entry
        .split_once(':')
        .ok_or_else(|| format!("deps.allow \"{entry}\" must be \"<cargo|npm|pypi|go>:<name>\""))?;
    let eco = Ecosystem::parse(eco).ok_or_else(|| {
        format!("deps.allow \"{entry}\": unknown system \"{eco}\" (cargo, npm, pypi, go)")
    })?;
    let bad = name.is_empty()
        || name.chars().count() > MAX_ALLOW_NAME
        || name.chars().any(|c| c.is_whitespace() || c.is_control());
    if bad {
        return Err(format!(
            "deps.allow \"{entry}\": the name must not be empty, must have no spaces and be at most {MAX_ALLOW_NAME} characters"
        ));
    }
    Ok(format!("{}:{}", eco.id(), eco.normalize(name)))
}

fn type_name(value: &toml::Value) -> &'static str {
    match value {
        toml::Value::String(_) => "a string",
        toml::Value::Integer(_) => "an integer",
        toml::Value::Float(_) => "a float",
        toml::Value::Boolean(_) => "true/false",
        toml::Value::Datetime(_) => "a date-time",
        toml::Value::Array(_) => "a list",
        toml::Value::Table(_) => "a table",
    }
}

fn parse_layer(
    layer: LayerKind,
    text: &str,
    catalog: &[RuleInfo],
) -> Result<(Layer, Vec<PolicyIssue>), String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| {
        let first = e.to_string().lines().next().unwrap_or_default().to_owned();
        format!("cannot read TOML ({first})")
    })?;
    let mut warnings = Vec::new();
    let mut unknown = |key: String| warnings.push(PolicyIssue::UnknownKey { layer, key });
    match table.get("version") {
        None => return Err("no version (must be version = 1)".to_owned()),
        Some(toml::Value::Integer(SCHEMA_VERSION)) => {}
        Some(toml::Value::Integer(v)) => {
            return Err(format!("unknown version {v} (supported: {SCHEMA_VERSION})"));
        }
        Some(other) => {
            return Err(format!(
                "version must be an integer, not {}",
                type_name(other)
            ));
        }
    }
    let mut out = Layer::default();
    for (key, value) in &table {
        match key.as_str() {
            "version" => {}
            "verdict" => {
                let toml::Value::Table(verdict) = value else {
                    return Err(format!("verdict must be a table, not {}", type_name(value)));
                };
                for (vkey, vvalue) in verdict {
                    if vkey != "rules" {
                        unknown(format!("verdict.{vkey}"));
                        continue;
                    }
                    let toml::Value::Table(rules) = vvalue else {
                        return Err(format!(
                            "verdict.rules must be a table, not {}",
                            type_name(vvalue)
                        ));
                    };
                    for (rule_key, level) in rules {
                        let full = format!("verdict.rules.\"{rule_key}\"");
                        let toml::Value::String(level) = level else {
                            return Err(format!(
                                "{full} must be \"red\", \"yellow\" or \"info\", not {}",
                                type_name(level)
                            ));
                        };
                        let level = Level::parse(level).ok_or_else(|| {
                            format!("{full} = \"{level}\" — must be red, yellow or info")
                        })?;
                        let (check, rule) =
                            rule_key.split_once('/').unwrap_or(("", rule_key.as_str()));
                        if STRUCTURAL_CHECKS.contains(&check) {
                            return Err(format!(
                                "{full}: rules of {check} cannot be adjusted (floor POL-2)"
                            ));
                        }
                        let Some(info) =
                            catalog.iter().find(|c| c.check == check && c.rule == rule)
                        else {
                            unknown(full);
                            continue;
                        };
                        let floor = Level::floor_for(info.severity);
                        if level < floor {
                            return Err(format!(
                                "{full} = \"{}\" is below the floor \"{}\" of a {:?} rule (POL-2)",
                                level.as_str(),
                                floor.as_str(),
                                info.severity
                            ));
                        }
                        out.rules.insert(rule_key.clone(), level);
                    }
                }
            }
            "limits" => {
                let toml::Value::Table(limits) = value else {
                    return Err(format!("limits must be a table, not {}", type_name(value)));
                };
                for (lkey, lvalue) in limits {
                    let Some(spec) = LIMIT_SPECS.iter().find(|s| s.key == lkey) else {
                        unknown(format!("limits.{lkey}"));
                        continue;
                    };
                    let toml::Value::Integer(n) = lvalue else {
                        return Err(format!(
                            "limits.{lkey} must be an integer, not {}",
                            type_name(lvalue)
                        ));
                    };
                    let n = u64::try_from(*n)
                        .ok()
                        .filter(|n| (spec.min..=spec.max).contains(n))
                        .ok_or_else(|| {
                            format!(
                                "limits.{lkey} = {n} is outside the range {}–{}",
                                spec.min, spec.max
                            )
                        })?;
                    out.limits.push((spec, n));
                }
            }
            "deps" => {
                let toml::Value::Table(deps) = value else {
                    return Err(format!("deps must be a table, not {}", type_name(value)));
                };
                for (dkey, dvalue) in deps {
                    if dkey != "allow" {
                        unknown(format!("deps.{dkey}"));
                        continue;
                    }
                    let toml::Value::Array(entries) = dvalue else {
                        return Err(format!(
                            "deps.allow must be a list, not {}",
                            type_name(dvalue)
                        ));
                    };
                    for entry in entries {
                        let toml::Value::String(entry) = entry else {
                            return Err(format!(
                                "deps.allow must be a list of strings, not {}",
                                type_name(entry)
                            ));
                        };
                        out.deps_allow.insert(parse_allow_entry(entry)?);
                    }
                }
            }
            other => unknown(other.to_owned()),
        }
    }
    Ok((out, warnings))
}

pub fn resolve(sources: &[(LayerKind, LayerSource)], catalog: &[RuleInfo]) -> LoadedPolicy {
    let mut policy = Policy::builtin();
    let mut origin: BTreeMap<String, LayerKind> = BTreeMap::new();
    let mut layers = vec![LayerInfo {
        layer: LayerKind::Builtin,
        status: LayerStatus::Applied,
        sha256: None,
    }];
    let mut issues = Vec::new();
    for (kind, source) in sources {
        let kind = *kind;
        let (status, sha256) = match source {
            LayerSource::Absent => (LayerStatus::Absent, None),
            LayerSource::Unreadable(detail) => {
                issues.push(PolicyIssue::Invalid {
                    layer: kind,
                    detail: detail.clone(),
                });
                (LayerStatus::Rejected, None)
            }
            LayerSource::Text(text) => {
                let sha256 = Some(sha256_hex(text.as_bytes()));
                match parse_layer(kind, text, catalog) {
                    Ok((layer, warnings)) => {
                        issues.extend(warnings);
                        for (key, level) in layer.rules {
                            origin.insert(format!("verdict.rules.{key}"), kind);
                            policy.rules.insert(key, level);
                        }
                        for (spec, value) in layer.limits {
                            origin.insert(format!("limits.{}", spec.key), kind);
                            (spec.set)(&mut policy.limits, value);
                        }
                        policy.deps_allow.extend(layer.deps_allow);
                        (LayerStatus::Applied, sha256)
                    }
                    Err(detail) => {
                        issues.push(PolicyIssue::Invalid {
                            layer: kind,
                            detail,
                        });
                        (LayerStatus::Rejected, sha256)
                    }
                }
            }
        };
        layers.push(LayerInfo {
            layer: kind,
            status,
            sha256,
        });
    }
    let reductions = reductions(&policy, catalog, &origin);
    LoadedPolicy {
        hash: policy.hash(),
        policy,
        layers,
        issues,
        reductions,
    }
}

fn reductions(
    policy: &Policy,
    catalog: &[RuleInfo],
    origin: &BTreeMap<String, LayerKind>,
) -> Vec<Reduction> {
    let builtin = Limits::default();
    let mut out = Vec::new();
    let layer_of = |key: &str| origin.get(key).copied().unwrap_or(LayerKind::Builtin);
    for (key, level) in &policy.rules {
        let (check, rule) = key.split_once('/').unwrap_or(("", key.as_str()));
        let Some(info) = catalog.iter().find(|c| c.check == check && c.rule == rule) else {
            continue;
        };
        let base = Level::from_severity(info.severity);
        if *level < base {
            let full = format!("verdict.rules.{key}");
            out.push(Reduction {
                layer: layer_of(&full),
                key: full,
                from: base.as_str().to_owned(),
                to: level.as_str().to_owned(),
            });
        }
    }
    for spec in LIMIT_SPECS.iter().filter(|s| s.higher_reduces) {
        let (now, default) = ((spec.get)(&policy.limits), (spec.get)(&builtin));
        if now > default {
            let full = format!("limits.{}", spec.key);
            out.push(Reduction {
                layer: layer_of(&full),
                key: full,
                from: default.to_string(),
                to: now.to_string(),
            });
        }
    }
    out
}

pub fn read_layer(path: &Path) -> LayerSource {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LayerSource::Absent,
        Err(e) => return LayerSource::Unreadable(format!("cannot read file metadata: {e}")),
    };
    if !meta.is_file() {
        return LayerSource::Unreadable("not a regular file".to_owned());
    }
    if meta.len() > MAX_POLICY_BYTES {
        return LayerSource::Unreadable(format!(
            "{} bytes, over the limit of {MAX_POLICY_BYTES}",
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    let read = arkguard_winsec::open_ordinary(path)
        .and_then(|f| f.take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes));
    if let Err(e) = read {
        return LayerSource::Unreadable(format!("cannot read the file: {e}"));
    }
    if bytes.len() as u64 > MAX_POLICY_BYTES {
        return LayerSource::Unreadable(format!("over the limit of {MAX_POLICY_BYTES} bytes"));
    }
    match decode(&bytes) {
        Decoded::Text { text, .. } => LayerSource::Text(text),
        Decoded::Binary => LayerSource::Unreadable("a binary file".to_owned()),
        Decoded::InvalidEncoding => {
            LayerSource::Unreadable("encoding is not UTF-8 / UTF-16 with BOM".to_owned())
        }
    }
}

pub fn user_policy_path(dirs: &AppDirs) -> std::path::PathBuf {
    dirs.config.join("policy.toml")
}

pub fn workspace_policy_path(dirs: &AppDirs, workspace_id: &str) -> Option<std::path::PathBuf> {
    let valid = !workspace_id.is_empty()
        && workspace_id.len() <= 64
        && workspace_id.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| {
        dirs.config
            .join("workspaces")
            .join(format!("{workspace_id}.toml"))
    })
}

pub fn load(dirs: &AppDirs, workspace_id: Option<&str>, catalog: &[RuleInfo]) -> LoadedPolicy {
    let mut sources = vec![(LayerKind::User, read_layer(&user_policy_path(dirs)))];
    if let Some(id) = workspace_id {
        let source = match workspace_policy_path(dirs, id) {
            Some(path) => read_layer(&path),
            None => LayerSource::Unreadable(format!("invalid workspace id {id:?}")),
        };
        sources.push((LayerKind::Workspace, source));
    }
    resolve(&sources, catalog)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyChange {
    pub key: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

pub fn diff(before: &Policy, after: &Policy) -> Vec<PolicyChange> {
    let mut out = Vec::new();
    if before.version != after.version {
        out.push(PolicyChange {
            key: "version".to_owned(),
            before: Some(before.version.to_string()),
            after: Some(after.version.to_string()),
        });
    }
    let keys: std::collections::BTreeSet<&String> =
        before.rules.keys().chain(after.rules.keys()).collect();
    for key in keys {
        let (b, a) = (before.rules.get(key), after.rules.get(key));
        if b != a {
            out.push(PolicyChange {
                key: format!("verdict.rules.{key}"),
                before: b.map(|l| l.as_str().to_owned()),
                after: a.map(|l| l.as_str().to_owned()),
            });
        }
    }
    for spec in LIMIT_SPECS {
        let (b, a) = ((spec.get)(&before.limits), (spec.get)(&after.limits));
        if b != a {
            out.push(PolicyChange {
                key: format!("limits.{}", spec.key),
                before: Some(b.to_string()),
                after: Some(a.to_string()),
            });
        }
    }
    for entry in before.deps_allow.symmetric_difference(&after.deps_allow) {
        let mark = |p: &Policy| p.deps_allow.contains(entry).then(|| "allow".to_owned());
        out.push(PolicyChange {
            key: format!("deps.allow.{entry}"),
            before: mark(before),
            after: mark(after),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guards::{GuardRules, rule_catalog};
    use crate::secrets::SecretRules;

    fn catalog() -> Vec<RuleInfo> {
        rule_catalog(
            GuardRules::builtin().unwrap(),
            SecretRules::builtin().unwrap(),
        )
    }

    fn user(text: &str) -> LoadedPolicy {
        resolve(
            &[(LayerKind::User, LayerSource::Text(text.to_owned()))],
            &catalog(),
        )
    }

    fn invalid(loaded: &LoadedPolicy) -> bool {
        loaded
            .issues
            .iter()
            .any(|i| matches!(i, PolicyIssue::Invalid { .. }))
    }

    #[test]
    fn pol_1_builtin_is_strictest_and_overrides_nothing() {
        let loaded = resolve(&[], &catalog());
        assert_eq!(loaded.policy, Policy::builtin());
        assert!(loaded.policy.rules.is_empty());
        assert!(loaded.issues.is_empty() && loaded.reductions.is_empty());
        assert_eq!(loaded.policy.limits.blast(), BlastLimits::default());
        assert_eq!(loaded.policy.limits.patch(), PatchLimits::default());
    }

    #[test]
    fn pol_2_floor_rejects_structural_and_too_low_overrides() {
        for bad in [
            "\"scope/out-of-scope\" = \"yellow\"",
            "\"integrity/no-diff\" = \"info\"",
            "\"network/exfil-endpoint\" = \"info\"",
            "\"secrets/github-token\" = \"info\"",
        ] {
            let loaded = user(&format!("version = 1\n[verdict.rules]\n{bad}\n"));
            assert!(invalid(&loaded), "{bad} must be rejected: {loaded:?}");
            assert!(
                loaded.policy.rules.is_empty(),
                "{bad}: no part of the file may be used"
            );
        }
    }

    #[test]
    fn eth_4_lowering_within_floor_is_recorded_as_reduction() {
        let loaded = user(
            "version = 1\n[verdict.rules]\n\"network/network-call\" = \"yellow\"\n\"injection/prompt-injection\" = \"info\"\n[limits]\nblast_max_files = 50\n",
        );
        assert!(loaded.issues.is_empty(), "{:?}", loaded.issues);
        assert_eq!(
            loaded.policy.level_for("network", "network-call"),
            Some(Level::Yellow)
        );
        let keys: Vec<&str> = loaded.reductions.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "verdict.rules.injection/prompt-injection",
                "verdict.rules.network/network-call",
                "limits.blast_max_files"
            ]
        );
        assert!(loaded.reductions.iter().all(|r| r.layer == LayerKind::User));
    }

    #[test]
    fn pol_2_raising_is_allowed_and_not_a_reduction() {
        let loaded = user(
            "version = 1\n[verdict.rules]\n\"injection/prompt-injection\" = \"red\"\n[limits]\nblast_max_files = 5\n",
        );
        assert!(loaded.issues.is_empty() && loaded.reductions.is_empty());
        assert_eq!(
            loaded.policy.level_for("injection", "prompt-injection"),
            Some(Level::Red)
        );
        assert_eq!(loaded.policy.limits.blast_max_files, 5);
    }

    #[test]
    fn pol_3_bad_files_are_not_used_at_all() {
        for bad in [
            "[limits]\nblast_max_files = 5\n",
            "version = 2\n",
            "version = \"1\"\n",
            "version = 1\n[limits]\nblast_max_files = \"5\"\n",
            "version = 1\n[limits]\nblast_max_files = 0\n",
            "version = 1\n[limits]\npatch_max_bytes = 999999999999\n",
            "version = 1\n[limits]\nblast_max_lines = -1\n",
            "version = 1\nverdict = 5\n",
            "version = 1\n[verdict.rules]\n\"network/network-call\" = \"purple\"\n",
            "version = 1\n[verdict.rules]\n\"network/network-call\" = 1\n",
            "version = 1\n[limits\n",
            "version = 1\nlimits = [1, 2]\n",
        ] {
            let loaded = user(bad);
            assert!(invalid(&loaded), "{bad:?} must fail");
            assert_eq!(loaded.policy, Policy::builtin(), "{bad:?}");
            assert_eq!(loaded.layers[1].status, LayerStatus::Rejected);
        }
    }

    #[test]
    fn pol_3_valid_parts_of_a_bad_file_are_not_applied() {
        let loaded = user("version = 1\n[limits]\nblast_max_lines = 50\nblast_max_files = \"x\"\n");
        assert!(invalid(&loaded));
        assert_eq!(loaded.policy.limits.blast_max_lines, 1000);
    }

    #[test]
    fn pol_4_unknown_keys_warn_and_the_rest_applies() {
        let loaded = user(
            "version = 1\ncolour = \"red\"\n[limits]\nblast_max_filez = 5\nblast_max_lines = 500\n[verdict]\nmode = \"x\"\n[verdict.rules]\n\"network/no-such-rule\" = \"yellow\"\n",
        );
        let keys: Vec<String> = loaded
            .issues
            .iter()
            .map(|i| match i {
                PolicyIssue::UnknownKey { key, .. } => key.clone(),
                PolicyIssue::Invalid { detail, .. } => format!("INVALID {detail}"),
            })
            .collect();
        for expected in [
            "colour",
            "limits.blast_max_filez",
            "verdict.mode",
            "verdict.rules.\"network/no-such-rule\"",
        ] {
            assert!(
                keys.iter().any(|k| k == expected),
                "{expected} not in {keys:?}"
            );
        }
        assert!(!invalid(&loaded));
        assert_eq!(loaded.policy.limits.blast_max_lines, 500);
        assert!(loaded.policy.rules.is_empty());
        assert!(
            loaded
                .issues
                .iter()
                .all(|i| i.event() == "unknown-config-key")
        );
    }

    #[test]
    fn pol_2_later_layer_wins_and_bad_layer_is_skipped_alone() {
        let catalog = catalog();
        let loaded = resolve(
            &[
                (
                    LayerKind::User,
                    LayerSource::Text(
                        "version = 1\n[limits]\nblast_max_lines = 500\nblast_max_files = 7\n"
                            .into(),
                    ),
                ),
                (
                    LayerKind::Workspace,
                    LayerSource::Text("version = 1\n[limits]\nblast_max_lines = 300\n".into()),
                ),
            ],
            &catalog,
        );
        assert_eq!(loaded.policy.limits.blast_max_lines, 300);
        assert_eq!(loaded.policy.limits.blast_max_files, 7);
        let loaded = resolve(
            &[
                (LayerKind::User, LayerSource::Text("version = 9\n".into())),
                (
                    LayerKind::Workspace,
                    LayerSource::Text("version = 1\n[limits]\nblast_max_lines = 300\n".into()),
                ),
            ],
            &catalog,
        );
        assert_eq!(loaded.policy.limits.blast_max_lines, 300);
        assert_eq!(
            loaded.issues,
            [PolicyIssue::Invalid {
                layer: LayerKind::User,
                detail: "unknown version 9 (supported: 1)".into()
            }]
        );
        let statuses: Vec<LayerStatus> = loaded.layers.iter().map(|l| l.status).collect();
        assert_eq!(
            statuses,
            [
                LayerStatus::Applied,
                LayerStatus::Rejected,
                LayerStatus::Applied
            ]
        );
    }

    #[test]
    fn pol_5_hash_is_canonical_and_diff_names_each_change() {
        let a = user("version = 1\n[limits]\nblast_max_lines = 500\nblast_max_files = 7\n");
        let b = user("version = 1\n[limits]\nblast_max_files = 7\nblast_max_lines = 500\n");
        assert_eq!(a.hash, b.hash, "key order must not matter (ARC-2)");
        assert_ne!(
            a.layers[1].sha256, b.layers[1].sha256,
            "file hashes may differ"
        );
        let builtin = Policy::builtin();
        assert_ne!(a.hash, builtin.hash());
        let changes = diff(&builtin, &a.policy);
        assert_eq!(
            changes,
            [
                PolicyChange {
                    key: "limits.blast_max_files".into(),
                    before: Some("20".into()),
                    after: Some("7".into()),
                },
                PolicyChange {
                    key: "limits.blast_max_lines".into(),
                    before: Some("1000".into()),
                    after: Some("500".into()),
                },
            ]
        );
        assert!(diff(&a.policy, &b.policy).is_empty());
    }

    #[test]
    fn tst_2_policy_files_on_disk_are_bounded_and_checked() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(tmp.path());
        let catalog = catalog();
        let loaded = load(&dirs, None, &catalog);
        assert!(loaded.issues.is_empty());
        assert_eq!(loaded.layers[1].status, LayerStatus::Absent);
        std::fs::create_dir_all(&dirs.config).unwrap();
        let path = user_policy_path(&dirs);
        std::fs::write(&path, "#".repeat(MAX_POLICY_BYTES as usize + 1)).unwrap();
        assert!(invalid(&load(&dirs, None, &catalog)));
        std::fs::write(&path, [b'v', 0xC1, 0xD2, b'\n']).unwrap();
        assert!(invalid(&load(&dirs, None, &catalog)));
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(b"version = 1\n[limits]\nblast_max_files = 3\n");
        std::fs::write(&path, bom).unwrap();
        let loaded = load(&dirs, None, &catalog);
        assert!(loaded.issues.is_empty(), "{:?}", loaded.issues);
        assert_eq!(loaded.policy.limits.blast_max_files, 3);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(invalid(&load(&dirs, None, &catalog)));
    }

    #[test]
    fn io_2_workspace_id_must_be_plain_hex() {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(tmp.path());
        let catalog = catalog();
        for bad in ["", "..\\x", "../x", "abc/def", "zz", &"a".repeat(65)] {
            assert!(workspace_policy_path(&dirs, bad).is_none(), "{bad:?}");
            let loaded = load(&dirs, Some(bad), &catalog);
            assert!(
                loaded.issues.iter().any(|i| matches!(
                    i,
                    PolicyIssue::Invalid {
                        layer: LayerKind::Workspace,
                        ..
                    }
                )),
                "{bad:?}"
            );
        }
        let id = "0123456789abcdef";
        let path = workspace_policy_path(&dirs, id).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "version = 1\n[limits]\npatch_max_files = 9\n").unwrap();
        let loaded = load(&dirs, Some(id), &catalog);
        assert!(loaded.issues.is_empty(), "{:?}", loaded.issues);
        assert_eq!(loaded.policy.limits.patch_max_files, 9);
        assert_eq!(loaded.layers[2].status, LayerStatus::Applied);
    }

    #[test]
    fn dep_1_allowlist_is_validated_merged_and_hashed() {
        let catalog = catalog();
        for bad in [
            "version = 1\n[deps]\nallow = \"npm:x\"\n",
            "version = 1\n[deps]\nallow = [1]\n",
            "version = 1\n[deps]\nallow = [\"x\"]\n",
            "version = 1\n[deps]\nallow = [\"maven:x\"]\n",
            "version = 1\n[deps]\nallow = [\"npm:\"]\n",
            "version = 1\n[deps]\nallow = [\"npm:a b\"]\n",
        ] {
            let loaded = user(bad);
            assert!(invalid(&loaded), "{bad:?} must fail");
            assert!(loaded.policy.deps_allow.is_empty());
        }
        let loaded = resolve(
            &[
                (
                    LayerKind::User,
                    LayerSource::Text(
                        "version = 1\n[deps]\nallow = [\"pypi:Django_Rest\"]\n".into(),
                    ),
                ),
                (
                    LayerKind::Workspace,
                    LayerSource::Text(
                        "version = 1\n[deps]\nallow = [\"npm:left-pad\"]\nmode = 1\n".into(),
                    ),
                ),
            ],
            &catalog,
        );
        let allow: Vec<&str> = loaded
            .policy
            .deps_allow
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(allow, ["npm:left-pad", "pypi:django-rest"]);
        assert!(
            loaded.reductions.is_empty(),
            "an allowlist is not a weakening"
        );
        assert_eq!(loaded.issues.len(), 1, "deps.mode = unknown key");
        assert_ne!(loaded.hash, Policy::builtin().hash());
        let changes = diff(&Policy::builtin(), &loaded.policy);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].key, "deps.allow.npm:left-pad");
        assert_eq!(changes[0].before, None);
    }

    #[test]
    fn dat_1_parse_errors_do_not_echo_file_content() {
        let loaded = user("version = 1\nnot valid ARKGUARDFAKE_SECRET_VALUE\n");
        let json = serde_json::to_string(&loaded).unwrap();
        assert!(invalid(&loaded));
        assert!(!json.contains("ARKGUARDFAKE"), "{json}");
        assert!(json.contains("line 2"), "{json}");
    }
}
