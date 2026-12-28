use crate::distribution::{KeyPurpose, TrustStore, embedded_keys, verify_with};
use crate::fetch::{FetchFailure, net_error};
use crate::logs::{self, AuditRecord};
use crate::ops::{Env, ErrorKind, OpError};
use crate::signing::NAMESPACE_UPDATE;
use serde::{Deserialize, Serialize};

pub const UPDATE_HOST: &str = "arkadianguard.com";
pub const FEED_PATH: &str = "/releases/latest.json";
pub const SIGNATURE_PATH: &str = "/releases/latest.json.sig";
pub const MAX_FEED_BYTES: usize = 16 * 1024;
const FORMAT: u32 = 1;
const STALE_DAYS: u64 = 90;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feed {
    format: u32,
    version: String,
    issued_unix: u64,
    download: String,
    sha256: String,
    #[serde(default)]
    notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateView {
    pub published: bool,
    pub current: String,
    pub latest: String,
    pub newer: bool,
    pub download: String,
    pub sha256: String,
    pub notes: String,
    pub age_days: u64,
    pub stale: bool,
    pub warnings: Vec<String>,
}

fn version_key(version: &str) -> Option<([u64; 3], u8, u64)> {
    const LABELS: &[&str] = &["dev", "internal", "preview", "alpha", "beta", "rc"];
    let version = version.split('+').next()?;
    let (numbers, label) = version
        .split_once('-')
        .map_or((version, None), |(n, l)| (n, Some(l)));
    let mut parts = numbers.split('.').map(|n| n.parse::<u64>().ok());
    let triple = [parts.next()??, parts.next()??, parts.next()??];
    if parts.next().is_some() {
        return None;
    }
    let Some(label) = label else {
        return Some((triple, u8::MAX, 0));
    };
    let (name, n) = label.split_once('.').unwrap_or((label, "0"));
    let rank = u8::try_from(LABELS.iter().position(|l| *l == name)?).ok()?;
    Some((triple, rank, n.parse().ok()?))
}

fn refused(what: impl Into<String>) -> OpError {
    OpError::new(ErrorKind::Refused, what.into())
}

pub fn nothing_published(current: &str) -> UpdateView {
    UpdateView {
        published: false,
        current: current.to_owned(),
        latest: current.to_owned(),
        newer: false,
        download: String::new(),
        sha256: String::new(),
        notes: String::new(),
        age_days: 0,
        stale: false,
        warnings: Vec::new(),
    }
}

pub fn judge(
    feed: &[u8],
    signature: &[u8],
    current: &str,
    now_ms: u64,
) -> Result<UpdateView, OpError> {
    let store = embedded_keys(KeyPurpose::Release)
        .map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    judge_with(&store, feed, signature, current, now_ms)
}

pub fn judge_with(
    store: &TrustStore,
    feed: &[u8],
    signature: &[u8],
    current: &str,
    now_ms: u64,
) -> Result<UpdateView, OpError> {
    verify_with(store, feed, signature, NAMESPACE_UPDATE).map_err(|e| {
        refused(format!(
            "the update information failed its signature check, so nothing is offered: {e}"
        ))
    })?;
    let feed: Feed = serde_json::from_slice(feed)
        .map_err(|e| refused(format!("the update information cannot be read: {e}")))?;
    if feed.format != FORMAT {
        return Err(refused(
            "the update information is in a newer format — check the website",
        ));
    }
    let latest = version_key(&feed.version)
        .ok_or_else(|| refused(format!("not a version: {:?}", feed.version)))?;
    let own = version_key(current).ok_or_else(|| refused(format!("not a version: {current:?}")))?;
    let newer = latest > own;
    let place = format!("https://{UPDATE_HOST}/");
    if newer && !feed.download.starts_with(&place) {
        return Err(refused(
            "the download address is not on the ArkadianGuard website",
        ));
    }
    if newer && !crate::digest::is_sha256_hex(&feed.sha256) {
        return Err(refused("the update information has no valid SHA-256"));
    }
    let issued_ms = feed.issued_unix.saturating_mul(1000);
    let age_days = now_ms.saturating_sub(issued_ms) / DAY_MS;
    Ok(UpdateView {
        published: true,
        current: current.to_owned(),
        latest: feed.version,
        newer,
        download: if newer { feed.download } else { String::new() },
        sha256: if newer { feed.sha256 } else { String::new() },
        notes: if newer { feed.notes } else { String::new() },
        age_days,
        stale: age_days > STALE_DAYS || issued_ms > now_ms.saturating_add(DAY_MS),
        warnings: Vec::new(),
    })
}

pub fn check(
    env: &Env,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, FetchFailure>,
) -> Result<UpdateView, OpError> {
    check_by(env, fetch, |feed, signature| {
        judge(
            feed,
            signature,
            crate::ENGINE_VERSION,
            crate::fsutil::now_unix_ms(),
        )
    })
}

fn check_by(
    env: &Env,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, FetchFailure>,
    judge_fetched: impl FnOnce(&[u8], &[u8]) -> Result<UpdateView, OpError>,
) -> Result<UpdateView, OpError> {
    let record = |result: &str, detail: Option<String>| AuditRecord {
        action: "update-check".to_owned(),
        target: Some(UPDATE_HOST.to_owned()),
        result: result.to_owned(),
        detail,
        ..AuditRecord::default()
    };
    logs::audit(&env.dirs, env.channel, &record("started", None))?;
    let signature_of = |path| {
        fetch(UPDATE_HOST, path, MAX_FEED_BYTES).map_err(|e| {
            net_error(
                UPDATE_HOST,
                e,
                "the update signature was not found on arkadianguard.com, so the update information cannot be trusted",
            )
        })
    };
    let judged = match fetch(UPDATE_HOST, FEED_PATH, MAX_FEED_BYTES) {
        Err(FetchFailure::Status(404)) => Ok(nothing_published(crate::ENGINE_VERSION)),
        first => first
            .map_err(|e| net_error(UPDATE_HOST, e, "the update information was not found"))
            .and_then(|feed| {
                let signature = signature_of(SIGNATURE_PATH)?;
                judge_fetched(&feed, &signature)
            }),
    };
    let ending = match &judged {
        Ok(view) if !view.published => record(
            "ok",
            Some("no update information is published (404)".to_owned()),
        ),
        Ok(view) => record("ok", Some(format!("latest {}", view.latest))),
        Err(e) => record("failed", Some(e.message.clone())),
    };
    let ended = logs::audit(&env.dirs, env.channel, &ending);
    judged.map(|mut view| {
        if let Err(e) = ended {
            view.warnings
                .push(format!("the end of this check was not logged: {e}"));
        }
        view
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::PublicKey;
    use crate::signing::tests::{test_sign, test_signer};
    use std::path::Path;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn net_2_nothing_published_offers_nothing_and_says_so() {
        let v = nothing_published("0.9.0-dev");
        assert!(!v.published && !v.newer && !v.stale);
        assert_eq!(
            (v.current.as_str(), v.latest.as_str()),
            ("0.9.0-dev", "0.9.0-dev")
        );
        assert!(v.download.is_empty() && v.sha256.is_empty());
    }

    #[test]
    fn net_2_versions_order_with_their_labels() {
        let order = [
            "0.9.0-dev",
            "0.9.0-alpha.1",
            "0.9.0-beta.2",
            "0.9.0-beta.10",
            "0.9.0-rc.1",
            "0.9.0",
            "0.9.1-dev",
            "1.0.0",
        ];
        for pair in order.windows(2) {
            assert!(version_key(pair[0]) < version_key(pair[1]), "{pair:?}");
        }
        assert_eq!(version_key("0.9.0-dev+r.abc"), version_key("0.9.0-dev"));
        for bad in ["", "1.2", "1.2.3.4", "1.2.x", "1.2.3-nightly", "1.2.3-rc.x"] {
            assert_eq!(version_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn net_2_an_unsigned_feed_offers_nothing() {
        let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/signing");
        let key = std::fs::read_to_string(fx.join("release-test.pub.pem")).unwrap();
        let store = TrustStore {
            trusted: vec![PublicKey::parse_pem(&key).unwrap()],
            revoked: Vec::new(),
        };
        let feed = br#"{"format":1,"version":"9.9.9","issued_unix":1,"download":"https://arkadianguard.com/x","sha256":"00"}"#;
        assert!(judge_with(&store, feed, b"not a signature", "0.9.0-dev", NOW).is_err());
        let other = std::fs::read(fx.join("message.txt.sig")).unwrap();
        assert!(judge_with(&store, feed, &other, "0.9.0-dev", NOW).is_err());
        assert!(judge(feed, b"not a signature", "0.9.0-dev", NOW).is_err());
    }

    #[test]
    fn net_2_a_signed_feed_is_judged() {
        let (signer, public) = test_signer(3);
        let store = TrustStore {
            trusted: vec![public],
            revoked: Vec::new(),
        };
        let signed = |feed: &str| test_sign(&signer, NAMESPACE_UPDATE, feed.as_bytes());
        let sha = "a".repeat(64);
        let issued = (NOW - 10 * DAY_MS) / 1000;
        let feed = format!(
            r#"{{"format":1,"version":"0.9.1-beta.1","issued_unix":{issued},"download":"https://arkadianguard.com/d/x.zip","sha256":"{sha}","notes":"n"}}"#
        );
        let as_kit = test_sign(&signer, crate::signing::NAMESPACE_RELEASE, feed.as_bytes());
        assert!(judge_with(&store, feed.as_bytes(), &as_kit, "0.9.0-dev", NOW).is_err());
        let sig = signed(&feed);
        let view = judge_with(&store, feed.as_bytes(), &sig, "0.9.0-dev", NOW).unwrap();
        assert!(view.newer);
        assert_eq!((view.age_days, view.stale), (10, false));
        assert_eq!(view.download, "https://arkadianguard.com/d/x.zip");
        let view = judge_with(&store, feed.as_bytes(), &sig, "0.9.1", NOW).unwrap();
        assert!(!view.newer && view.download.is_empty());
        let later = NOW + 100 * DAY_MS;
        let view = judge_with(&store, feed.as_bytes(), &sig, "0.9.1", later).unwrap();
        assert!(!view.newer && view.stale);
        assert_eq!(view.age_days, 110);
        let changed = feed.replace("0.9.1-beta.1", "0.9.2-beta.1");
        assert!(judge_with(&store, changed.as_bytes(), &sig, "0.9.0-dev", NOW).is_err());
        let view = judge_with(&store, feed.as_bytes(), &sig, "0.9.1", NOW - 30 * DAY_MS).unwrap();
        assert!(view.stale);
        let ahead = feed.replace(&issued.to_string(), &u64::MAX.to_string());
        let ahead_sig = signed(&ahead);
        let view = judge_with(&store, ahead.as_bytes(), &ahead_sig, "0.9.1", NOW).unwrap();
        assert!(view.stale);
        let undated = feed.replace(&format!(r#""issued_unix":{issued},"#), "");
        let undated_sig = signed(&undated);
        assert!(judge_with(&store, undated.as_bytes(), &undated_sig, "0.9.0-dev", NOW).is_err());
        let away = feed.replace("arkadianguard.com", "example.org");
        let sig = signed(&away);
        assert!(judge_with(&store, away.as_bytes(), &sig, "0.9.0-dev", NOW).is_err());
    }

    #[test]
    fn arc_1_the_update_check_runs_in_core_with_a_fake_fetch() {
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let asked = std::cell::RefCell::new(Vec::new());
        let none = check(env, |host, path, max| {
            asked
                .borrow_mut()
                .push((host.to_owned(), path.to_owned(), max));
            Err(FetchFailure::Status(404))
        })
        .unwrap();
        assert!(!none.published);
        assert_eq!(
            asked.take(),
            [(UPDATE_HOST.to_owned(), FEED_PATH.to_owned(), MAX_FEED_BYTES)]
        );
        assert_eq!(crate::fetch::audit_count(env, "update-check", "started"), 1);
        assert_eq!(crate::fetch::audit_count(env, "update-check", "ok"), 1);

        let (signer, public) = test_signer(4);
        let store = TrustStore {
            trusted: vec![public],
            revoked: Vec::new(),
        };
        let issued = (NOW - DAY_MS) / 1000;
        let feed = format!(
            r#"{{"format":1,"version":"9.9.9","issued_unix":{issued},"download":"https://arkadianguard.com/d/x.zip","sha256":"{}"}}"#,
            "a".repeat(64)
        );
        let sig = test_sign(&signer, NAMESPACE_UPDATE, feed.as_bytes());
        let answer = |path: &str| match path {
            FEED_PATH => Ok(feed.clone().into_bytes()),
            SIGNATURE_PATH => Ok(sig.clone()),
            _ => Err(FetchFailure::Status(404)),
        };
        let view = check_by(
            env,
            |_, path, _| answer(path),
            |f, g| judge_with(&store, f, g, "0.9.0-dev", NOW),
        )
        .unwrap();
        assert!(view.published && view.newer);
        assert_eq!(view.latest, "9.9.9");
        assert_eq!(crate::fetch::audit_count(env, "update-check", "ok"), 2);

        let down = check(env, |_, _, _| Err(FetchFailure::Status(500))).unwrap_err();
        assert_eq!(down.kind, ErrorKind::Network);
        assert_eq!(
            down.message,
            "could not reach arkadianguard.com: the server answered 500"
        );
        let unsigned = check(env, |_, path, _| match path {
            FEED_PATH => Ok(feed.clone().into_bytes()),
            _ => Err(FetchFailure::Status(404)),
        })
        .unwrap_err();
        assert_eq!(unsigned.kind, ErrorKind::NotFound);
        assert_eq!(
            unsigned.message,
            "the update signature was not found on arkadianguard.com, so the update information cannot be trusted (arkadianguard.com answered 404)"
        );
        let forged = check_by(
            env,
            |_, path, _| answer(path),
            |f, _| judge_with(&store, f, b"not a signature", "0.9.0-dev", NOW),
        );
        assert!(forged.is_err());
        assert_eq!(crate::fetch::audit_count(env, "update-check", "failed"), 3);
        assert_eq!(crate::fetch::audit_count(env, "update-check", "started"), 5);
    }

    #[test]
    fn arc_1_an_update_check_whose_end_cannot_be_logged_says_so() {
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let logs = env.dirs.logs.clone();
        let away = logs.with_file_name("logs-away");
        let view = check(env, |_, _, _| {
            std::fs::rename(&logs, &away).unwrap();
            std::fs::write(&logs, b"not a folder").unwrap();
            Err(FetchFailure::Status(404))
        })
        .unwrap();
        assert!(!view.published);
        assert_eq!(view.warnings.len(), 1, "{:?}", view.warnings);
        assert!(
            view.warnings[0].starts_with("the end of this check was not logged: "),
            "{:?}",
            view.warnings
        );
        std::fs::remove_file(&logs).unwrap();
        std::fs::rename(&away, &logs).unwrap();
        assert_eq!(crate::fetch::audit_count(env, "update-check", "started"), 1);
        assert_eq!(crate::fetch::audit_count(env, "update-check", "ok"), 0);

        let quiet = check(env, |_, _, _| Err(FetchFailure::Status(404))).unwrap();
        assert!(quiet.warnings.is_empty(), "{:?}", quiet.warnings);
        assert_eq!(crate::fetch::audit_count(env, "update-check", "ok"), 1);
    }
}
