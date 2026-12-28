use crate::changes::{ChangeKind, ChangeSet, ItemStatus};
use crate::findings::{CheckRun, CheckStatus, Finding};
use crate::guards::CHECK_IDS;
use crate::paths::SafePath;
use crate::policy::{Level, LoadedPolicy, Reduction, STRUCTURAL_CHECKS};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Color {
    Green,
    Yellow,
    Red,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    AllowWithAudit,
    RequireApproval,
    Deny,
}

impl Decision {
    pub fn of(color: Color) -> Self {
        match color {
            Color::Green => Decision::AllowWithAudit,
            Color::Yellow => Decision::RequireApproval,
            Color::Red => Decision::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReasonSource {
    Finding,
    Check,
    Policy,
    ChangeSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason {
    pub color: Color,
    pub source: ReasonSource,
    pub check: Option<String>,
    pub rule_id: Option<String>,
    pub path: Option<SafePath>,
    pub line: Option<usize>,
    pub message: String,
    pub adjusted_from: Option<Level>,
    pub event: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CheckState {
    Completed,
    Skipped { reason: String },
    Failed { error: String },
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckSummary {
    pub check: String,
    pub required: bool,
    pub state: CheckState,
    pub rules_version: Option<u32>,
    pub findings: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemVerdict {
    pub path: SafePath,
    pub change: ChangeKind,
    pub status: ItemStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Acknowledgement {
    pub change_set_id: String,
    pub critical_files: BTreeSet<SafePath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub change_set_id: String,
    pub color: Color,
    pub decision: Decision,
    pub summary: String,
    pub reasons: Vec<Reason>,
    pub items: Vec<ItemVerdict>,
    pub checks: Vec<CheckSummary>,
    pub info_findings: usize,
    pub policy_hash: String,
    pub reductions: Vec<Reduction>,
    pub notes: Vec<String>,
}

fn check_order(check: &str) -> usize {
    CHECK_IDS
        .iter()
        .position(|c| *c == check)
        .unwrap_or(CHECK_IDS.len())
}

fn state_rank(state: &CheckState) -> u8 {
    match state {
        CheckState::Completed => 0,
        CheckState::Skipped { .. } => 1,
        CheckState::Failed { .. } => 2,
        CheckState::Missing => 3,
    }
}

struct Grouped<'a> {
    state: CheckState,
    rules_version: Option<u32>,
    findings: Vec<&'a Finding>,
}

fn group_runs(runs: &[CheckRun]) -> BTreeMap<String, Grouped<'_>> {
    let mut groups: BTreeMap<String, Grouped<'_>> = BTreeMap::new();
    for run in runs {
        let state = match &run.status {
            CheckStatus::Completed => CheckState::Completed,
            CheckStatus::Skipped { reason } => CheckState::Skipped {
                reason: reason.clone(),
            },
            CheckStatus::Failed { error } => CheckState::Failed {
                error: error.clone(),
            },
        };
        let group = groups.entry(run.check.clone()).or_insert(Grouped {
            state: CheckState::Completed,
            rules_version: run.rules_version,
            findings: Vec::new(),
        });
        if state_rank(&state) > state_rank(&group.state) {
            group.state = state;
        }
        group.rules_version = group.rules_version.max(run.rules_version);
        group.findings.extend(&run.findings);
    }
    groups
}

pub fn decide(
    changes: &ChangeSet,
    runs: &[CheckRun],
    policy: &LoadedPolicy,
    ack: Option<&Acknowledgement>,
) -> Verdict {
    let mut reasons = Vec::new();
    let mut notes = Vec::new();
    let mut info_findings = 0;

    let ack_files: BTreeSet<&SafePath> = match ack {
        Some(a) if a.change_set_id == changes.id => a.critical_files.iter().collect(),
        Some(a) => {
            notes.push(format!(
                "the critical file confirmation belongs to another change set ({}) — not used · confirm again after viewing this diff",
                a.change_set_id
            ));
            BTreeSet::new()
        }
        None => BTreeSet::new(),
    };
    let mut ack_used: BTreeSet<&SafePath> = BTreeSet::new();

    let groups = group_runs(runs);
    let mut checks: Vec<CheckSummary> = Vec::new();
    for id in CHECK_IDS {
        if !groups.contains_key(*id) {
            checks.push(CheckSummary {
                check: (*id).to_owned(),
                required: true,
                state: CheckState::Missing,
                rules_version: None,
                findings: 0,
            });
        }
    }
    for (id, group) in &groups {
        checks.push(CheckSummary {
            check: id.clone(),
            required: CHECK_IDS.contains(&id.as_str()),
            state: group.state.clone(),
            rules_version: group.rules_version,
            findings: group.findings.len(),
        });
    }
    checks
        .sort_by(|a, b| (check_order(&a.check), &a.check).cmp(&(check_order(&b.check), &b.check)));
    for c in &checks {
        let detail = match &c.state {
            CheckState::Completed => continue,
            CheckState::Missing => "did not run".to_owned(),
            CheckState::Skipped { reason } => format!("was skipped ({reason})"),
            CheckState::Failed { error } => format!("failed ({error})"),
        };
        let (color, tail) = if c.required {
            (
                Color::Red,
                "this result cannot be used to decide (fail closed) — check again",
            )
        } else {
            (
                Color::Yellow,
                "optional checker — the result does not cover this part",
            )
        };
        reasons.push(Reason {
            color,
            source: ReasonSource::Check,
            check: Some(c.check.clone()),
            rule_id: None,
            path: None,
            line: None,
            message: format!("checker {} {detail} · {tail}", c.check),
            adjusted_from: None,
            event: Some("check-failed".to_owned()),
        });
    }
    let all_required_ok = checks
        .iter()
        .filter(|c| c.required)
        .all(|c| c.state == CheckState::Completed);

    for group in groups.values() {
        for f in &group.findings {
            let base = Level::from_severity(f.severity);
            let mut level = base;
            if !STRUCTURAL_CHECKS.contains(&f.check.as_str())
                && let Some(set) = policy.policy.level_for(&f.check, &f.rule_id)
            {
                level = set;
            }
            let floor = Level::floor_for(f.severity);
            if level < floor {
                notes.push(format!(
                    "policy sets {}/{} below the floor — level {} is used instead (POL-2)",
                    f.check,
                    f.rule_id,
                    floor.as_str()
                ));
                level = floor;
            }
            let mut message = f.message.clone();
            let acked = f.check == "scope"
                && f.rule_id == "critical-file"
                && f.path.as_ref().is_some_and(|p| ack_files.contains(p));
            if acked && level == Level::Red {
                level = Level::Yellow;
                message.push_str(" · the user confirmed this file — still review the diff");
                if let Some(p) = &f.path {
                    ack_used.insert(p);
                }
            }
            let color = match level {
                Level::Info => {
                    info_findings += 1;
                    continue;
                }
                Level::Yellow => Color::Yellow,
                Level::Red => Color::Red,
            };
            reasons.push(Reason {
                color,
                source: ReasonSource::Finding,
                check: Some(f.check.clone()),
                rule_id: Some(f.rule_id.clone()),
                path: f.path.clone(),
                line: f.line,
                message,
                adjusted_from: (level != base).then_some(base),
                event: f.event.clone(),
            });
        }
    }
    for p in ack_files.difference(&ack_used) {
        notes.push(format!(
            "{p} was confirmed, but it is not a critical file flagged in this set — the confirmation has no effect"
        ));
    }

    if changes.items.is_empty() && changes.invalid_sections.is_empty() {
        reasons.push(Reason {
            color: Color::Yellow,
            source: ReasonSource::ChangeSet,
            check: None,
            rule_id: None,
            path: None,
            line: None,
            message: "nothing changed to check — if you pasted a patch, check that it is a complete unified diff".to_owned(),
            adjusted_from: None,
            event: None,
        });
    }

    for issue in &policy.issues {
        reasons.push(Reason {
            color: Color::Yellow,
            source: ReasonSource::Policy,
            check: None,
            rule_id: None,
            path: None,
            line: None,
            message: issue.message(),
            adjusted_from: None,
            event: Some(issue.event().to_owned()),
        });
    }

    reasons.sort_by(|a, b| {
        (
            std::cmp::Reverse(a.color),
            a.source,
            a.check.as_deref().map(check_order),
            &a.check,
            &a.path,
            a.line,
            &a.rule_id,
            &a.message,
        )
            .cmp(&(
                std::cmp::Reverse(b.color),
                b.source,
                b.check.as_deref().map(check_order),
                &b.check,
                &b.path,
                b.line,
                &b.rule_id,
                &b.message,
            ))
    });
    notes.sort();
    notes.dedup();

    let items = changes
        .items
        .iter()
        .map(|item| {
            let status = match &item.status {
                ItemStatus::Invalid { .. }
                | ItemStatus::PartiallyParsed { .. }
                | ItemStatus::Blocked { .. } => item.status.clone(),
                ItemStatus::Extracted | ItemStatus::SafeToReview => {
                    let mut blocked: Vec<String> = reasons
                        .iter()
                        .filter(|r| r.color == Color::Red && r.path.as_ref() == Some(&item.path))
                        .map(|r| r.message.clone())
                        .collect();
                    blocked.dedup();
                    if !blocked.is_empty() {
                        ItemStatus::Blocked { reasons: blocked }
                    } else if all_required_ok {
                        ItemStatus::SafeToReview
                    } else {
                        ItemStatus::Extracted
                    }
                }
            };
            ItemVerdict {
                path: item.path.clone(),
                change: item.change.clone(),
                status,
            }
        })
        .collect();

    let color = reasons
        .iter()
        .map(|r| r.color)
        .max()
        .unwrap_or(Color::Green);
    let summary = summary(
        color,
        &reasons,
        &checks,
        partial_checks(&groups),
        &policy.reductions,
    );
    Verdict {
        change_set_id: changes.id.clone(),
        color,
        decision: Decision::of(color),
        summary,
        reasons,
        items,
        checks,
        info_findings,
        policy_hash: policy.hash.clone(),
        reductions: policy.reductions.clone(),
        notes,
    }
}

fn partial_checks(groups: &BTreeMap<String, Grouped<'_>>) -> usize {
    groups
        .values()
        .filter(|g| {
            g.state == CheckState::Completed
                && g.findings
                    .iter()
                    .any(|f| crate::report::leaves_unchecked(f))
        })
        .count()
}

fn summary(
    color: Color,
    reasons: &[Reason],
    checks: &[CheckSummary],
    partial: usize,
    reductions: &[Reduction],
) -> String {
    let red = reasons.iter().filter(|r| r.color == Color::Red).count();
    let yellow = reasons.iter().filter(|r| r.color == Color::Yellow).count();
    let completed = checks
        .iter()
        .filter(|c| c.state == CheckState::Completed)
        .count();
    let mut text = match color {
        Color::Red if yellow > 0 => {
            format!("Stop: {red} issue(s) to fix before use and {yellow} more to review")
        }
        Color::Red => format!("Stop: {red} issue(s) to fix before use"),
        Color::Yellow => format!("Review {yellow} issue(s) before use"),
        Color::Green => format!(
            "No problems found by the {completed} checkers that ran{} — only known patterns can be checked and the project's tests were not run; have a person review before use",
            if partial == 0 {
                String::new()
            } else {
                format!(", but {partial} of them could not check everything")
            }
        ),
    };
    if !reductions.is_empty() {
        text.push_str(&format!(
            " · policy weakens protection in {} place(s)",
            reductions.len()
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::{ChangeItem, ChangeSource, Content};
    use crate::guards::{GuardRules, rule_catalog};
    use crate::policy::{LayerKind, LayerSource, Policy, PolicyIssue, resolve};
    use crate::secrets::{SecretRules, Severity};

    fn path(p: &str) -> SafePath {
        SafePath::parse(p).unwrap()
    }

    fn item(p: &str, status: ItemStatus) -> ChangeItem {
        ChangeItem {
            path: path(p),
            change: ChangeKind::Modified,
            status,
            lines_added: 1,
            lines_removed: 1,
            old: Content::Text("a\n".into()),
            new: Content::Text("b\n".into()),
            added: Vec::new(),
            removed: Vec::new(),
        }
    }

    fn changes(items: Vec<ChangeItem>) -> ChangeSet {
        ChangeSet {
            id: "cs1".into(),
            source: ChangeSource::Patch {
                sha256: String::new(),
            },
            items,
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        }
    }

    fn finding(check: &str, rule: &str, severity: Severity, p: Option<&str>) -> Finding {
        Finding {
            check: check.into(),
            rule_id: rule.into(),
            severity,
            path: p.map(path),
            line: Some(1),
            message: format!("{check}/{rule} found — fix as described"),
            evidence: None,
            event: None,
        }
    }

    fn runs(extra: Vec<Finding>) -> Vec<CheckRun> {
        CHECK_IDS
            .iter()
            .map(|id| {
                let mine = extra.iter().filter(|f| f.check == *id).cloned().collect();
                CheckRun::completed(id, None, mine)
            })
            .collect()
    }

    fn builtin() -> LoadedPolicy {
        resolve(&[], &[])
    }

    fn user_policy(text: &str) -> LoadedPolicy {
        let catalog = rule_catalog(
            GuardRules::builtin().unwrap(),
            SecretRules::builtin().unwrap(),
        );
        resolve(
            &[(LayerKind::User, LayerSource::Text(text.into()))],
            &catalog,
        )
    }

    #[test]
    fn ux_1_green_only_when_required_checks_ran_and_nothing_medium_or_above() {
        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let low = finding(
            "blast-radius",
            "format-only",
            Severity::Low,
            Some("src/a.py"),
        );
        let v = decide(&cs, &runs(vec![low]), &builtin(), None);
        assert_eq!(v.color, Color::Green);
        assert!(v.reasons.is_empty());
        assert_eq!(v.info_findings, 1);
        let expected = format!("the {} checkers", CHECK_IDS.len());
        assert!(v.summary.contains(&expected), "{}", v.summary);
        assert!(!v.summary.contains("could not check"), "{}", v.summary);
        assert_eq!(v.items[0].status, ItemStatus::SafeToReview);
        assert_eq!(v.policy_hash, Policy::builtin().hash());
    }

    #[test]
    fn eth_1_green_says_how_many_checkers_could_not_check_everything() {
        let cs = changes(vec![item("src/a.txt", ItemStatus::Extracted)]);
        let unread = |check: &str, rule: &str| finding(check, rule, Severity::Low, None);
        for (found, partial) in [
            (vec![unread("syntax", "syntax-not-checked")], 1),
            (vec![unread("integrity", "note")], 1),
            (vec![unread("blast-radius", "binary-change")], 1),
            (
                vec![
                    unread("integrity", "sensitive-not-tracked"),
                    unread("integrity", "note"),
                    unread("syntax", "syntax-not-checked"),
                ],
                2,
            ),
        ] {
            let v = decide(&cs, &runs(found), &builtin(), None);
            assert_eq!(v.color, Color::Green);
            let expected = format!(
                "by the {} checkers that ran, but {partial} of them could not check everything",
                CHECK_IDS.len()
            );
            assert!(v.summary.contains(&expected), "{}", v.summary);
            assert!(!v.summary.contains("fully"), "{}", v.summary);
        }
    }

    #[test]
    fn ux_6_decision_follows_color() {
        assert_eq!(Decision::of(Color::Green), Decision::AllowWithAudit);
        assert_eq!(Decision::of(Color::Yellow), Decision::RequireApproval);
        assert_eq!(Decision::of(Color::Red), Decision::Deny);
        let json = serde_json::to_string(&Decision::of(Color::Yellow)).unwrap();
        assert_eq!(json, "\"require-approval\"");
    }

    #[test]
    fn ux_1_every_color_comes_with_reasons_that_point_somewhere() {
        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let v = decide(
            &cs,
            &runs(vec![finding(
                "injection",
                "prompt-injection",
                Severity::Medium,
                Some("src/a.py"),
            )]),
            &builtin(),
            None,
        );
        assert_eq!(v.color, Color::Yellow);
        assert_eq!(v.reasons.len(), 1);
        let r = &v.reasons[0];
        assert_eq!(
            (r.check.as_deref(), r.rule_id.as_deref()),
            (Some("injection"), Some("prompt-injection"))
        );
        assert!(!r.message.is_empty() && r.path.is_some());
        assert!(v.summary.starts_with("Review 1 issue"), "{}", v.summary);

        let v = decide(
            &cs,
            &runs(vec![finding(
                "commands",
                "pipe-to-shell",
                Severity::Critical,
                Some("src/a.py"),
            )]),
            &builtin(),
            None,
        );
        assert_eq!(v.color, Color::Red);
        assert!(v.summary.starts_with("Stop"), "{}", v.summary);
        assert!(v.reasons.iter().all(|r| !r.message.is_empty()));
    }

    #[test]
    fn dev_2_fail_closed_when_a_required_check_is_missing_skipped_or_failed() {
        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let mut missing = runs(Vec::new());
        missing.retain(|r| r.check != "secrets");
        let mut skipped = runs(Vec::new());
        skipped[4].status = CheckStatus::Skipped {
            reason: "test".into(),
        };
        let mut failed = runs(Vec::new());
        failed[1].status = CheckStatus::Failed {
            error: "test".into(),
        };
        for (name, r) in [
            ("missing", missing),
            ("skipped", skipped),
            ("failed", failed),
        ] {
            let v = decide(&cs, &r, &builtin(), None);
            assert_eq!(v.color, Color::Red, "{name}");
            assert!(
                v.reasons.iter().any(|r| r.source == ReasonSource::Check
                    && r.event.as_deref() == Some("check-failed")),
                "{name}: {:?}",
                v.reasons
            );
            assert_eq!(v.items[0].status, ItemStatus::Extracted, "{name}");
        }
        let mut extra = runs(Vec::new());
        extra.push(CheckRun {
            check: "project-tests".into(),
            rules_version: None,
            status: CheckStatus::Skipped {
                reason: "not run yet (L1)".into(),
            },
            findings: Vec::new(),
        });
        let v = decide(&cs, &extra, &builtin(), None);
        assert_eq!(v.color, Color::Yellow);
        assert_eq!(v.items[0].status, ItemStatus::SafeToReview);
    }

    #[test]
    fn io_4_final_status_per_item() {
        let cs = changes(vec![
            item("src/bad.py", ItemStatus::Extracted),
            item("src/ok.py", ItemStatus::Extracted),
            item(
                "src/broken.py",
                ItemStatus::Invalid {
                    reasons: vec!["x".into()],
                },
            ),
            item(
                "src/part.py",
                ItemStatus::PartiallyParsed {
                    reasons: vec!["y".into()],
                },
            ),
        ]);
        let f = finding(
            "network",
            "exfil-endpoint",
            Severity::Critical,
            Some("src/bad.py"),
        );
        let v = decide(&cs, &runs(vec![f]), &builtin(), None);
        let status = |p: &str| {
            v.items
                .iter()
                .find(|i| i.path.as_str() == p)
                .map(|i| i.status.clone())
                .unwrap()
        };
        assert!(matches!(status("src/bad.py"), ItemStatus::Blocked { .. }));
        assert_eq!(status("src/ok.py"), ItemStatus::SafeToReview);
        assert!(matches!(
            status("src/broken.py"),
            ItemStatus::Invalid { .. }
        ));
        assert!(matches!(
            status("src/part.py"),
            ItemStatus::PartiallyParsed { .. }
        ));
    }

    #[test]
    fn eth_4_policy_override_changes_color_and_is_reported() {
        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let r = runs(vec![finding(
            "network",
            "network-call",
            Severity::High,
            Some("src/a.py"),
        )]);
        assert_eq!(decide(&cs, &r, &builtin(), None).color, Color::Red);
        let policy =
            user_policy("version = 1\n[verdict.rules]\n\"network/network-call\" = \"yellow\"\n");
        assert!(policy.issues.is_empty(), "{:?}", policy.issues);
        let v = decide(&cs, &r, &policy, None);
        assert_eq!(v.color, Color::Yellow);
        assert_eq!(v.reasons[0].adjusted_from, Some(Level::Red));
        assert_eq!(v.reductions.len(), 1);
        assert!(
            v.summary
                .contains("policy weakens protection in 1 place(s)"),
            "{}",
            v.summary
        );
        assert_ne!(v.policy_hash, Policy::builtin().hash());
    }

    #[test]
    fn pol_2_floor_and_structural_checks_hold_even_if_policy_is_tampered() {
        let mut policy = builtin();
        policy
            .policy
            .rules
            .insert("scope/out-of-scope".into(), Level::Info);
        policy
            .policy
            .rules
            .insert("network/exfil-endpoint".into(), Level::Info);
        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let v = decide(
            &cs,
            &runs(vec![
                finding("scope", "out-of-scope", Severity::High, Some("src/a.py")),
                finding(
                    "network",
                    "exfil-endpoint",
                    Severity::Critical,
                    Some("src/b.py"),
                ),
            ]),
            &policy,
            None,
        );
        let level = |rule: &str| {
            v.reasons
                .iter()
                .find(|r| r.rule_id.as_deref() == Some(rule))
                .map(|r| r.color)
        };
        assert_eq!(level("out-of-scope"), Some(Color::Red));
        assert_eq!(level("exfil-endpoint"), Some(Color::Yellow));
        assert!(
            v.notes.iter().any(|n| n.contains("below the floor")),
            "{:?}",
            v.notes
        );
    }

    #[test]
    fn scp_3_critical_files_need_acknowledgement_bound_to_this_change_set() {
        let cs = changes(vec![item(
            ".github/workflows/ci.yml",
            ItemStatus::Extracted,
        )]);
        let r = runs(vec![finding(
            "scope",
            "critical-file",
            Severity::High,
            Some(".github/workflows/ci.yml"),
        )]);
        assert_eq!(decide(&cs, &r, &builtin(), None).color, Color::Red);
        let mut ack = Acknowledgement {
            change_set_id: "cs1".into(),
            critical_files: [path(".github/workflows/ci.yml")].into(),
        };
        let v = decide(&cs, &r, &builtin(), Some(&ack));
        assert_eq!(v.color, Color::Yellow);
        assert_eq!(v.reasons[0].adjusted_from, Some(Level::Red));
        ack.change_set_id = "other".into();
        let v = decide(&cs, &r, &builtin(), Some(&ack));
        assert_eq!(v.color, Color::Red);
        assert!(v.notes.iter().any(|n| n.contains("another change set")));
        let ack = Acknowledgement {
            change_set_id: "cs1".into(),
            critical_files: [path("src/x.py")].into(),
        };
        let v = decide(&cs, &r, &builtin(), Some(&ack));
        assert_eq!(v.color, Color::Red);
        assert!(v.notes.iter().any(|n| n.contains("src/x.py")));
    }

    #[test]
    fn dev_2_nothing_to_check_or_broken_policy_is_never_green() {
        let v = decide(&changes(Vec::new()), &runs(Vec::new()), &builtin(), None);
        assert_eq!(v.color, Color::Yellow);
        assert_eq!(v.reasons[0].source, ReasonSource::ChangeSet);

        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let mut policy = builtin();
        policy.issues.push(PolicyIssue::UnknownKey {
            layer: LayerKind::User,
            key: "limits.typo".into(),
        });
        let v = decide(&cs, &runs(Vec::new()), &policy, None);
        assert_eq!(v.color, Color::Yellow);
        assert_eq!(v.reasons[0].event.as_deref(), Some("unknown-config-key"));
    }

    #[test]
    fn arc_2_verdict_does_not_depend_on_run_order() {
        let cs = changes(vec![
            item("src/a.py", ItemStatus::Extracted),
            item("src/b.py", ItemStatus::Extracted),
        ]);
        let r = runs(vec![
            finding("network", "plain-http", Severity::Medium, Some("src/b.py")),
            finding(
                "commands",
                "broad-delete",
                Severity::Critical,
                Some("src/a.py"),
            ),
            finding(
                "completeness",
                "todo-added",
                Severity::Medium,
                Some("src/a.py"),
            ),
        ]);
        let mut reversed = r.clone();
        reversed.reverse();
        let a = decide(&cs, &r, &builtin(), None);
        let b = decide(&cs, &reversed, &builtin(), None);
        assert_eq!(a, b);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
        assert_eq!(a.reasons[0].color, Color::Red, "red must come first");
    }

    #[test]
    fn duplicate_check_runs_use_the_worst_status() {
        let cs = changes(vec![item("src/a.py", ItemStatus::Extracted)]);
        let mut r = runs(Vec::new());
        r.push(CheckRun {
            check: "secrets".into(),
            rules_version: Some(1),
            status: CheckStatus::Failed {
                error: "cannot read rules".into(),
            },
            findings: Vec::new(),
        });
        let v = decide(&cs, &r, &builtin(), None);
        assert_eq!(v.color, Color::Red);
        let secrets = v.checks.iter().find(|c| c.check == "secrets").unwrap();
        assert!(matches!(secrets.state, CheckState::Failed { .. }));
    }
}
