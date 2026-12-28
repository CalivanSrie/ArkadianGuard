use crate::appdirs::{display_path, webview_dirs};
use crate::digest::sha256_hex;
use crate::logs::{self, AuditRecord, ChainKind, ChainReport, SecurityRecord};
use crate::ops::{Env, ErrorKind, OpError, SavedFile, audit_before_write, rules, write_user_file};
use crate::policy::{self, LayerInfo, Reduction};
use crate::redact::{Numbering, redact};
use crate::secrets::SecretRules;
use crate::{ENGINE_VERSION, PRODUCT_NAME, release};
use serde::Serialize;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const ID_LEN: usize = 16;
const MAX_CRASH_FILES: usize = 3;
const CRASH_TAIL_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct DiagStorage {
    pub config: String,
    pub vault: String,
    pub state: String,
    pub cache: String,
    pub temp: String,
    pub logs: String,
    pub home_overridden: bool,
    pub webview: Vec<DiagWebview>,
    pub legacy_plain_vault: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagWebview {
    pub identifier: String,
    pub path: String,
    pub exists: bool,
    pub legacy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagPolicy {
    pub hash: String,
    pub layers: Vec<LayerInfo>,
    pub issues: Vec<String>,
    pub reductions: Vec<Reduction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainCheck {
    pub kind: ChainKind,
    pub report: Option<ChainReport>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashExcerpt {
    pub file: String,
    pub bytes: u64,
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagBundle {
    pub tool: String,
    pub engine_version: String,
    pub release_status: String,
    pub channel: Option<String>,
    pub release_label: Vec<String>,
    pub recipient_id: Option<String>,
    pub os: String,
    pub arch: String,
    pub storage: DiagStorage,
    pub rules: Vec<String>,
    pub policy: DiagPolicy,
    pub chains: Vec<ChainCheck>,
    pub crash_logs: Vec<CrashExcerpt>,
    pub not_included: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagPreview {
    pub id: String,
    pub bundle: DiagBundle,
    pub text: String,
}

fn redact_text(text: &str, secrets: &SecretRules) -> String {
    let scan = secrets.scan_report(text);
    let mut out = redact(text, &scan.findings, &mut Numbering::default()).text;
    if scan.truncated {
        out = "(left out — more secrets than the scanner's cap)".to_owned();
    }
    out
}

fn crash_logs(dir: &Path, secrets: &SecretRules) -> Vec<CrashExcerpt> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("crash-") && n.ends_with(".log"))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names.reverse();
    names
        .into_iter()
        .take(MAX_CRASH_FILES)
        .map(|name| read_tail(&dir.join(&name), &name, secrets))
        .collect()
}

fn read_tail(path: &Path, name: &str, secrets: &SecretRules) -> CrashExcerpt {
    let read = || -> std::io::Result<(u64, Vec<u8>)> {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(CRASH_TAIL_BYTES)))?;
        let mut buf = Vec::new();
        file.take(CRASH_TAIL_BYTES).read_to_end(&mut buf)?;
        Ok((len, buf))
    };
    match read() {
        Ok((len, buf)) => CrashExcerpt {
            file: name.to_owned(),
            bytes: len,
            text: redact_text(&String::from_utf8_lossy(&buf), secrets),
            truncated: len > CRASH_TAIL_BYTES,
        },
        Err(e) => CrashExcerpt {
            file: name.to_owned(),
            bytes: 0,
            text: format!("(unreadable: {e})"),
            truncated: false,
        },
    }
}

pub fn preview(env: &Env) -> Result<DiagPreview, OpError> {
    let rules = rules()?;
    let loaded = policy::load(&env.dirs, None, &rules.catalog());
    let d = &env.dirs;
    let chains = [ChainKind::Audit, ChainKind::Security, ChainKind::Agent]
        .into_iter()
        .map(|kind| match logs::verify(d, kind) {
            Ok(report) => ChainCheck {
                kind,
                report: Some(report),
                error: None,
            },
            Err(e) => ChainCheck {
                kind,
                report: None,
                error: Some(e.to_string()),
            },
        })
        .collect();
    let bundle = DiagBundle {
        tool: PRODUCT_NAME.to_owned(),
        engine_version: ENGINE_VERSION.to_owned(),
        release_status: release::STATUS.to_owned(),
        channel: release::channel().map(str::to_owned),
        release_label: release::LABEL.iter().map(|l| (*l).to_owned()).collect(),
        recipient_id: crate::recipient::current().id().map(str::to_owned),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        storage: DiagStorage {
            config: display_path(&d.config),
            vault: display_path(&d.vault),
            state: display_path(&d.state),
            cache: display_path(&d.cache),
            temp: display_path(&d.temp),
            logs: display_path(&d.logs),
            home_overridden: d.overridden,
            webview: webview_dirs()
                .into_iter()
                .map(|w| DiagWebview {
                    identifier: w.identifier.to_owned(),
                    path: display_path(&w.path),
                    exists: w.path.is_dir(),
                    legacy: w.legacy,
                })
                .collect(),
            legacy_plain_vault: d.vault.join(crate::vault::LEGACY_PLAIN_DIR).is_dir(),
        },
        rules: rules.versions(),
        policy: DiagPolicy {
            hash: loaded.hash.clone(),
            layers: loaded.layers.clone(),
            issues: loaded.issues.iter().map(|i| i.message()).collect(),
            reductions: loaded.reductions.clone(),
        },
        chains,
        crash_logs: crash_logs(&d.logs, rules.secrets),
        not_included: vec![
            "workspace file contents and the workspace name".to_owned(),
            "audit / security log (only the hash chain check is included)".to_owned(),
            "snapshots and policy file contents (only hashes)".to_owned(),
            "debug log".to_owned(),
        ],
    };
    let text = serde_json::to_string_pretty(&bundle).map_err(|e| {
        OpError::new(
            ErrorKind::Internal,
            format!("could not build the diagnostics: {e}"),
        )
    })?;
    Ok(DiagPreview {
        id: sha256_hex(text.as_bytes())[..ID_LEN].to_owned(),
        bundle,
        text,
    })
}

pub fn save(
    env: &Env,
    target: &Path,
    confirm_id: &str,
    overwrite: bool,
) -> Result<SavedFile, OpError> {
    let p = preview(env)?;
    if p.id != confirm_id {
        return Err(OpError::new(
            ErrorKind::Changed,
            format!(
                "diagnostics changed after the preview (confirmed {confirm_id} but it is now {}) — look again and confirm once more",
                p.id
            ),
        ));
    }
    let sha256 = sha256_hex(p.text.as_bytes());
    logs::audit(
        &env.dirs,
        env.channel,
        &AuditRecord {
            action: "diag-saved".to_owned(),
            input_hash: Some(sha256.clone()),
            policy_hash: Some(p.bundle.policy.hash.clone()),
            result: "writing".to_owned(),
            detail: overwrite.then(|| "overwrite".to_owned()),
            ..AuditRecord::default()
        },
    )
    .map_err(audit_before_write)?;
    let shown = write_user_file(target, &p.text, overwrite)?;
    let mut warnings = Vec::new();
    let mut events = vec![SecurityRecord {
        event: "diag-bundle-created".to_owned(),
        reason: format!("saved diagnostics ({} bytes)", p.text.len()),
        ..SecurityRecord::default()
    }];
    for chain in &p.bundle.chains {
        if let Some(broken) = chain.report.as_ref().and_then(|r| r.broken.as_ref()) {
            events.push(SecurityRecord {
                event: "audit-chain-broken".to_owned(),
                reason: format!("{} line {}: {}", broken.file, broken.line, broken.reason),
                ..SecurityRecord::default()
            });
        }
    }
    for event in events {
        if let Err(e) = logs::security(&env.dirs, env.channel, &event) {
            warnings.push(format!("could not record the security event: {e}"));
            break;
        }
    }
    Ok(SavedFile {
        path: shown,
        bytes: p.text.len(),
        sha256,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::check;
    use crate::ops::tests::{patch_input, setup};
    use std::fs;

    #[test]
    fn dat_4_diag_is_previewed_then_saved_with_matching_id() {
        let s = setup();
        check(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        fs::write(
            s.env.dirs.logs.join("crash-2026-10-03.log"),
            "panic at src\\x.rs\nKEY = 'AKIAARKGUARDFAKE0001'\n",
        )
        .unwrap();
        let p = preview(&s.env).unwrap();
        assert!(!p.text.contains("ARKGUARDFAKE"), "{}", p.text);
        assert_eq!(p.bundle.crash_logs.len(), 1);
        assert!(
            p.bundle
                .chains
                .iter()
                .all(|c| c.report.as_ref().is_some_and(|r| r.broken.is_none()))
        );
        assert_eq!(preview(&s.env).unwrap().id, p.id, "no time = stable id");

        let target = s.ws.path().join("diag.json");
        assert_eq!(
            save(&s.env, &target, "0000000000000000", false)
                .unwrap_err()
                .kind,
            ErrorKind::Changed
        );
        assert!(!target.exists());
        let saved = save(&s.env, &target, &p.id, false).unwrap();
        assert!(saved.warnings.is_empty(), "{:?}", saved.warnings);
        assert_eq!(fs::read_to_string(&target).unwrap(), p.text);
        let again = preview(&s.env).unwrap();
        assert_ne!(again.id, p.id);
        assert_eq!(
            save(&s.env, &target, &again.id, false).unwrap_err().kind,
            ErrorKind::Refused
        );
    }

    #[test]
    fn rel_3_diag_states_release_status_and_channel() {
        let s = setup();
        let p = preview(&s.env).unwrap();
        assert_eq!(p.bundle.release_status, release::STATUS);
        assert_eq!(p.bundle.channel.as_deref(), release::channel());
        assert!(
            p.bundle.channel.is_some(),
            "the version must carry a label (REL-2)"
        );
        assert!(p.text.contains(release::STATUS), "{}", p.text);
        for line in release::LABEL {
            assert!(
                p.text.contains(line),
                "the label must be in the problem report: {line}"
            );
        }
    }

    #[test]
    fn dat_5_diag_lists_webview_folders_including_legacy() {
        let s = setup();
        let p = preview(&s.env).unwrap();
        let ids: Vec<&str> = p
            .bundle
            .storage
            .webview
            .iter()
            .map(|w| w.identifier.as_str())
            .collect();
        assert!(ids.contains(&crate::appdirs::WEBVIEW_IDENTIFIER), "{ids:?}");
        for legacy in crate::appdirs::LEGACY_WEBVIEW_IDENTIFIERS {
            assert!(ids.contains(&legacy), "{ids:?}");
        }
        assert!(p.bundle.storage.webview.iter().any(|w| w.legacy));
        if let Some(home) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let home = home.to_string_lossy().to_lowercase();
            assert!(
                p.bundle
                    .storage
                    .webview
                    .iter()
                    .all(|w| !w.path.to_lowercase().contains(&home)),
                "paths must hide the user folder (DAT-1)"
            );
        }
    }

    #[test]
    fn dat_4_broken_chain_is_reported() {
        let s = setup();
        check(&s.env, &s.root, &patch_input("01-clean.diff", &["src/**"])).unwrap();
        let audit_file = fs::read_dir(&s.env.dirs.logs)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("audit-")
            })
            .unwrap();
        let text = fs::read_to_string(&audit_file).unwrap();
        fs::write(
            &audit_file,
            text.replacen("\"result\":\"", "\"result\":\"x", 1),
        )
        .unwrap();
        let p = preview(&s.env).unwrap();
        let audit = p
            .bundle
            .chains
            .iter()
            .find(|c| c.kind == ChainKind::Audit)
            .unwrap();
        assert!(audit.report.as_ref().unwrap().broken.is_some());
    }
}
