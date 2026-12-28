use crate::paths::{SafePath, special_entry};
use crate::signing::{self, NAMESPACE_RELEASE, PublicKey, SigError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

pub const SUMS_FILE: &str = "SHA256SUMS";
pub const SIG_FILE: &str = "SHA256SUMS.sig";
pub const MANIFEST_FILE: &str = "release-manifest.json";
const KEYS_TOML: &str = include_str!("../rules/release-keys.toml");
const MAX_SUMS: u64 = 1024 * 1024;
const MAX_SIG: u64 = 1024;
const MAX_FILES: usize = 10_000;

pub const MEANING: &str = "Pass = the files come from a trusted key holder and were not changed after signing · it does not certify freedom from vulnerabilities or malware · it is not a Windows Authenticode signature (Windows may show Unknown publisher / SmartScreen)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistError {
    Input { detail: String },
    Keys { detail: String },
}

impl fmt::Display for DistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DistError::Input { detail } => write!(f, "cannot check the kit: {detail}"),
            DistError::Keys { detail } => write!(f, "the program's key list is damaged: {detail}"),
        }
    }
}

impl std::error::Error for DistError {}

fn input(detail: impl Into<String>) -> DistError {
    DistError::Input {
        detail: detail.into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyPurpose {
    Release,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeys {
    version: u32,
    #[serde(rename = "key", default)]
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    purpose: KeyPurpose,
    key: String,
    fingerprint: String,
    added: String,
    #[serde(default)]
    revoked: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    pub trusted: Vec<PublicKey>,
    pub revoked: Vec<PublicKey>,
}

impl TrustStore {
    pub fn is_revoked(&self, fingerprint: &str) -> bool {
        self.revoked.iter().any(|k| k.fingerprint() == fingerprint)
    }
}

pub fn parse_keys(source: &str, purpose: KeyPurpose) -> Result<TrustStore, DistError> {
    let keys_error = |detail: String| DistError::Keys { detail };
    let raw: RawKeys = toml::from_str(source).map_err(|e| {
        keys_error(
            e.to_string()
                .lines()
                .next()
                .unwrap_or("cannot read TOML")
                .to_owned(),
        )
    })?;
    if raw.version != 1 {
        return Err(keys_error(format!("unknown version {}", raw.version)));
    }
    let mut store = TrustStore::default();
    for k in raw.keys {
        let key = PublicKey::from_base64(&k.key).map_err(|e| keys_error(e.to_string()))?;
        if key.fingerprint() != k.fingerprint {
            return Err(keys_error(format!(
                "fingerprint of the key added on {} does not match the key",
                k.added
            )));
        }
        if k.purpose != purpose {
            continue;
        }
        if k.revoked {
            store.revoked.push(key);
        } else {
            store.trusted.push(key);
        }
    }
    let revoked = store.revoked.clone();
    store.trusted.retain(|k| !revoked.contains(k));
    Ok(store)
}

pub fn embedded_keys(purpose: KeyPurpose) -> Result<TrustStore, DistError> {
    static RELEASE: OnceLock<Result<TrustStore, DistError>> = OnceLock::new();
    let cell = match purpose {
        KeyPurpose::Release => &RELEASE,
    };
    cell.get_or_init(|| parse_keys(KEYS_TOML, purpose)).clone()
}

pub fn verify_with(
    store: &TrustStore,
    message: &[u8],
    signature: &[u8],
    namespace: &str,
) -> Result<signing::Verified, SigError> {
    if let Ok(v) = signing::verify(message, signature, namespace, &store.revoked) {
        return Err(SigError::Revoked {
            fingerprint: v.fingerprint,
        });
    }
    signing::verify(message, signature, namespace, &store.trusted)
}

pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().to_string());
    let meta = fs::symlink_metadata(path).map_err(|_| format!("{name} not found"))?;
    if special_entry(&meta).is_some() || !meta.is_file() {
        return Err(format!("{name} is not a regular file"));
    }
    if meta.len() > max {
        return Err(format!(
            "{name} is unusually large ({} bytes · limit {max})",
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read {name}: {e}"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(format!("{name} is unusually large (limit {max} bytes)"));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SignatureCheck {
    Verified { fingerprint: String },
    Failed { reason: String },
    NoTrustedKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileState {
    Ok,
    Mismatch,
    Missing,
    NotAFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileCheck {
    pub path: String,
    pub state: FileState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DistReport {
    pub signature: SignatureCheck,
    pub files: Vec<FileCheck>,
    pub unlisted: Vec<String>,
    pub manifest: Option<BTreeMap<String, String>>,
    pub ok: bool,
    pub meaning: &'static str,
}

pub fn parse_sums(text: &str) -> Result<Vec<(SafePath, String)>, DistError> {
    if text.contains('\0') {
        return Err(input(format!("{SUMS_FILE} contains a NUL character")));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let bad = |why: &str| input(format!("{SUMS_FILE} line {n}: {why}"));
        if line.len() < 67 || !line.is_char_boundary(64) {
            return Err(bad("format is not \"<sha256>  <file>\""));
        }
        let (hash, rest) = line.split_at(64);
        if !crate::digest::is_sha256_hex(hash) {
            return Err(bad("hash must be 64 lowercase hex characters"));
        }
        let path = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or_else(|| bad("hash and file name must be separated by 2 spaces"))?;
        let path = SafePath::parse(path).map_err(|e| bad(&format!("unsafe path ({e:?})")))?;
        if !seen.insert(path.key()) {
            return Err(bad("duplicate file"));
        }
        out.push((path, hash.to_owned()));
    }
    if out.is_empty() {
        return Err(input(format!("{SUMS_FILE} has no entries")));
    }
    Ok(out)
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn walk(root: &Path) -> Result<Vec<String>, DistError> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| input(e.to_string()))? {
            let entry = entry.map_err(|e| input(e.to_string()))?;
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let meta = fs::symlink_metadata(entry.path()).map_err(|e| input(e.to_string()))?;
            if meta.is_dir() && special_entry(&meta).is_none() {
                stack.push((entry.path(), rel));
            } else {
                out.push(rel);
            }
            if out.len() > MAX_FILES {
                return Err(input(format!("more than {MAX_FILES} files — not a kit")));
            }
        }
    }
    Ok(out)
}

pub fn verify_folder(folder: &Path, store: &TrustStore) -> Result<DistReport, DistError> {
    let sums_path = folder.join(SUMS_FILE);
    if fs::symlink_metadata(&sums_path).is_err() {
        return Err(input(format!(
            "no {SUMS_FILE} in this folder — not an ArkadianGuard kit"
        )));
    }
    let sums_bytes = read_bounded(&sums_path, MAX_SUMS).map_err(input)?;
    let sums_text =
        std::str::from_utf8(&sums_bytes).map_err(|_| input(format!("{SUMS_FILE} is not UTF-8")))?;
    let listed = parse_sums(sums_text)?;

    let signature = if store.trusted.is_empty() && store.revoked.is_empty() {
        SignatureCheck::NoTrustedKey
    } else {
        match read_bounded(&folder.join(SIG_FILE), MAX_SIG) {
            Err(reason) => SignatureCheck::Failed { reason },
            Ok(signature) => match verify_with(store, &sums_bytes, &signature, NAMESPACE_RELEASE) {
                Ok(v) => SignatureCheck::Verified {
                    fingerprint: v.fingerprint,
                },
                Err(e) => SignatureCheck::Failed {
                    reason: e.to_string(),
                },
            },
        }
    };

    let mut files = Vec::with_capacity(listed.len());
    let mut manifest = None;
    for (path, hash) in &listed {
        let target = folder.join(path.as_str());
        let state = match fs::symlink_metadata(&target) {
            Err(_) => FileState::Missing,
            Ok(m) if special_entry(&m).is_some() || !m.is_file() => FileState::NotAFile,
            Ok(_) => match sha256_file(&target) {
                Ok(actual) if actual == *hash => FileState::Ok,
                Ok(_) => FileState::Mismatch,
                Err(_) => FileState::Missing,
            },
        };
        if state == FileState::Ok && path.as_str() == MANIFEST_FILE {
            manifest = read_manifest(&target);
        }
        files.push(FileCheck {
            path: path.as_str().to_owned(),
            state,
        });
    }
    let listed_keys: BTreeSet<String> = listed.iter().map(|(p, _)| p.key()).collect();
    let mut unlisted: Vec<String> = walk(folder)?
        .into_iter()
        .filter(|rel| rel != SUMS_FILE && rel != SIG_FILE)
        .filter(|rel| SafePath::parse(rel).map_or(true, |p| !listed_keys.contains(&p.key())))
        .collect();
    unlisted.sort();
    let ok = matches!(signature, SignatureCheck::Verified { .. })
        && files.iter().all(|f| f.state == FileState::Ok)
        && unlisted.is_empty();
    Ok(DistReport {
        signature,
        files,
        unlisted,
        manifest,
        ok,
        meaning: MEANING,
    })
}

fn read_manifest(path: &Path) -> Option<BTreeMap<String, String>> {
    let value: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let mut out = BTreeMap::new();
    for key in [
        "product",
        "version",
        "release_status",
        "channel",
        "created",
        "recipient_id",
        "evaluation_ends",
    ] {
        if let Some(text) = value.get(key).and_then(|v| v.as_str()) {
            out.insert(key.to_owned(), text.to_owned());
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::tests::{test_sign, test_signer};
    use std::path::PathBuf;

    fn fx(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/signing")
            .join(name)
    }

    fn test_key() -> PublicKey {
        PublicKey::parse_pem(&fs::read_to_string(fx("release-test.pub.pem")).unwrap()).unwrap()
    }

    fn test_store() -> TrustStore {
        TrustStore {
            trusted: vec![
                PublicKey::parse_pem(&fs::read_to_string(fx("release-test.pub.pem")).unwrap())
                    .unwrap(),
            ],
            revoked: Vec::new(),
        }
    }

    #[test]
    fn dep_2_embedded_key_list_loads_and_is_checked() {
        let release = embedded_keys(KeyPurpose::Release).unwrap();
        assert!(
            !release.trusted.is_empty(),
            "release-keys.toml has no release key"
        );
        assert!(!KEYS_TOML.contains("purpose = \"license\""));
        let key = test_key();
        let fp = key.fingerprint();
        let good = format!(
            "version = 1\n[[key]]\npurpose = \"release\"\nkey = \"{}\"\nfingerprint = \"{fp}\"\nadded = \"2026-10-04\"\n",
            key.to_base64()
        );
        assert_eq!(
            parse_keys(&good, KeyPurpose::Release)
                .unwrap()
                .trusted
                .len(),
            1
        );
        assert!(matches!(
            parse_keys(
                &good.replace("purpose = \"release\"", "purpose = \"license\""),
                KeyPurpose::Release
            ),
            Err(DistError::Keys { .. })
        ));
        let wrong_fp = good.replace(&fp, "SHA256:AAAA");
        assert!(matches!(
            parse_keys(&wrong_fp, KeyPurpose::Release),
            Err(DistError::Keys { .. })
        ));
        let revoked = good.replace("added =", "revoked = true\nadded =");
        let store = parse_keys(&revoked, KeyPurpose::Release).unwrap();
        assert!(store.trusted.is_empty() && store.is_revoked(&fp));
        let err = verify_with(
            &store,
            &fs::read(fx("message.txt")).unwrap(),
            &fs::read(fx("message.txt.sig")).unwrap(),
            NAMESPACE_RELEASE,
        )
        .unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
    }

    #[test]
    fn dep_5_the_published_release_verifies_with_the_embedded_keys() {
        let published = |name: &str| fs::read(fx("published-0.9.0-alpha.1").join(name)).unwrap();
        let sums = published(SUMS_FILE);
        let signature = published(SIG_FILE);
        let store = embedded_keys(KeyPurpose::Release).unwrap();
        let verified = verify_with(&store, &sums, &signature, NAMESPACE_RELEASE).unwrap();
        assert_eq!(
            verified.fingerprint,
            "SHA256:7aad90e642de60e1c8aeffae6903c13b238e16d4fa1476900708b517ffce2dd3"
        );
        let mut changed = sums.clone();
        changed[0] ^= 1;
        assert_eq!(
            verify_with(&store, &changed, &signature, NAMESPACE_RELEASE).unwrap_err(),
            SigError::BadSignature
        );
        assert!(
            store.trusted.iter().any(|k| k.fingerprint()
                == "SHA256:79a0ac6083c6203c31020b4cbe5926f01500470ab38a28d964f4ab504493828d"),
            "the older release key stays trusted (SIGNING section 6)"
        );
    }

    #[test]
    fn dep_2_revoked_key_wins_and_oversized_signature_is_not_read() {
        let key = test_key();
        let fp = key.fingerprint();
        let entry = |extra: &str| {
            format!(
                "[[key]]\npurpose = \"release\"\nkey = \"{}\"\nfingerprint = \"{fp}\"\n{extra}added = \"2026-10-04\"\n",
                key.to_base64()
            )
        };
        let both = format!("version = 1\n{}{}", entry(""), entry("revoked = true\n"));
        let store = parse_keys(&both, KeyPurpose::Release).unwrap();
        assert!(store.trusted.is_empty() && store.is_revoked(&fp));
        let from_file = TrustStore {
            trusted: test_store().trusted,
            revoked: vec![key],
        };
        let err = verify_with(
            &from_file,
            &fs::read(fx("message.txt")).unwrap(),
            &fs::read(fx("message.txt.sig")).unwrap(),
            NAMESPACE_RELEASE,
        )
        .unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.exe"), b"binary").unwrap();
        let sum: String = Sha256::digest(b"binary")
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        fs::write(dir.path().join(SUMS_FILE), format!("{sum}  app.exe\n")).unwrap();
        let big = fs::File::create(dir.path().join(SIG_FILE)).unwrap();
        big.set_len(MAX_SIG + 1).unwrap();
        drop(big);
        let report = verify_folder(dir.path(), &test_store()).unwrap();
        assert!(
            matches!(&report.signature, SignatureCheck::Failed { reason } if reason.contains("unusually large")),
            "{:?}",
            report.signature
        );
        assert!(!report.ok);
    }

    #[test]
    fn dep_2_sums_parser_is_strict() {
        let h = "a".repeat(64);
        assert!(parse_sums(&format!("{h}  app.exe\0\n")).is_err());
        assert!(parse_sums(&format!("arkguard-update\0{h}  app.exe\n")).is_err());
        assert_eq!(
            parse_sums(&format!("{h}  app.exe\n{h} *docs/x.md\n"))
                .unwrap()
                .len(),
            2
        );
        for bad in [
            String::new(),
            format!("{h} app.exe"),
            format!("{}  app.exe", "A".repeat(64)),
            format!("{h}  ../evil.exe"),
            format!("{h}  C:/x.exe"),
            format!("{h}  a.exe\n{h}  A.EXE"),
            "short".to_owned(),
        ] {
            assert!(parse_sums(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn dep_2_folder_check_reports_hash_missing_and_unlisted_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.exe"), b"binary").unwrap();
        fs::create_dir_all(dir.path().join("docs")).unwrap();
        fs::write(dir.path().join("docs/readme.md"), b"read me").unwrap();
        let sum = |b: &[u8]| {
            Sha256::digest(b)
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
        };
        let sums = format!(
            "{}  app.exe\n{}  docs/readme.md\n{}  gone.dll\n",
            sum(b"binary"),
            sum(b"tampered?"),
            sum(b"x")
        );
        fs::write(dir.path().join(SUMS_FILE), &sums).unwrap();
        fs::write(dir.path().join("extra.dll"), b"evil").unwrap();
        let report = verify_folder(dir.path(), &TrustStore::default()).unwrap();
        assert_eq!(report.signature, SignatureCheck::NoTrustedKey);
        let state: BTreeMap<&str, FileState> = report
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.state))
            .collect();
        assert_eq!(state["app.exe"], FileState::Ok);
        assert_eq!(state["docs/readme.md"], FileState::Mismatch);
        assert_eq!(state["gone.dll"], FileState::Missing);
        assert_eq!(report.unlisted, ["extra.dll"]);
        assert!(!report.ok);

        let signed = tempfile::tempdir().unwrap();
        fs::copy(fx("message.txt"), signed.path().join(SUMS_FILE)).unwrap();
        fs::copy(fx("message.txt.sig"), signed.path().join(SIG_FILE)).unwrap();
        assert!(matches!(
            verify_folder(signed.path(), &test_store()),
            Err(DistError::Input { .. })
        ));
        assert!(matches!(
            verify_folder(&dir.path().join("docs"), &test_store()),
            Err(DistError::Input { .. })
        ));
    }

    #[test]
    fn dep_2_signed_folder_passes_then_fails_when_touched() {
        let (signer, public) = test_signer(5);
        let kit = tempfile::tempdir().unwrap();
        fs::write(kit.path().join("arkguard.exe"), b"exe").unwrap();
        fs::write(
            kit.path().join(MANIFEST_FILE),
            br#"{"product":"ArkadianGuard","version":"0.9.0-preview.1","release_status":"pre-release","channel":"preview"}"#,
        )
        .unwrap();
        let sums: String = ["arkguard.exe", MANIFEST_FILE]
            .iter()
            .map(|n| format!("{}  {n}\n", sha256_file(&kit.path().join(n)).unwrap()))
            .collect();
        fs::write(kit.path().join(SUMS_FILE), &sums).unwrap();
        fs::write(
            kit.path().join(SIG_FILE),
            test_sign(&signer, NAMESPACE_RELEASE, sums.as_bytes()),
        )
        .unwrap();
        let store = TrustStore {
            trusted: vec![public],
            revoked: Vec::new(),
        };
        let report = verify_folder(kit.path(), &store).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(
            report.manifest.as_ref().unwrap()["version"],
            "0.9.0-preview.1"
        );
        assert!(
            !verify_folder(kit.path(), &test_store()).unwrap().ok,
            "another key"
        );

        fs::write(kit.path().join("arkguard.exe"), b"exe!").unwrap();
        assert!(
            !verify_folder(kit.path(), &store).unwrap().ok,
            "file was changed"
        );
        let forged = sums.replace(
            &sha256_file(&kit.path().join(MANIFEST_FILE)).unwrap(),
            &"0".repeat(64),
        );
        fs::write(kit.path().join(SUMS_FILE), forged).unwrap();
        let report = verify_folder(kit.path(), &store).unwrap();
        assert!(matches!(report.signature, SignatureCheck::Failed { .. }));
        assert!(!report.ok);
    }
}
