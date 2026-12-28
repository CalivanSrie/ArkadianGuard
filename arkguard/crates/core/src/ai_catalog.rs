use crate::distribution::{KeyPurpose, TrustStore, embedded_keys, verify_with};
use crate::ops::{ErrorKind, OpError};
use crate::signing::NAMESPACE_AI_CATALOG;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const CATALOG_PATH: &str = "/releases/ai-extensions.json";
pub const CATALOG_SIGNATURE_PATH: &str = "/releases/ai-extensions.json.sig";
pub const MAX_CATALOG_BYTES: usize = 64 * 1024;
const FORMAT: u32 = 1;
const STALE_DAYS: u64 = 90;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_PROVIDERS: usize = 32;
const MAX_BLOCKED: usize = 256;
const MAX_NOTES: usize = 500;
const EMBEDDED: &str = include_str!("../rules/ai-catalog.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Adapter {
    pub id: &'static str,
    pub name: &'static str,
    pub vendor: &'static str,
    pub download_host: &'static str,
}

pub const ADAPTERS: &[Adapter] = &[Adapter {
    id: "claude-code",
    name: "Claude Code",
    vendor: "Anthropic",
    download_host: "downloads.claude.ai",
}];

pub fn adapter(id: &str) -> Option<&'static Adapter> {
    ADAPTERS.iter().find(|a| a.id == id)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    format: u32,
    issued_unix: u64,
    providers: Vec<Entry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub adapter: String,
    #[serde(default)]
    pub blocked_versions: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

pub fn make_list(
    issued_unix: u64,
    providers: Vec<Entry>,
    now_ms: u64,
) -> Result<(String, CatalogView), OpError> {
    let providers = providers
        .into_iter()
        .map(|e| Entry {
            adapter: e.adapter.trim().to_owned(),
            blocked_versions: e
                .blocked_versions
                .iter()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .collect(),
            notes: e.notes.trim().to_owned(),
        })
        .collect();
    let list = Catalog {
        format: FORMAT,
        issued_unix,
        providers,
    };
    let text = serde_json::to_string_pretty(&list)
        .map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?
        + "\n";
    if text.len() > MAX_CATALOG_BYTES {
        return Err(refused("the AI extension list is too large"));
    }
    let view = parse(text.as_bytes(), CatalogSource::Website, now_ms)?;
    Ok((text, view))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderView {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub download_host: String,
    pub blocked_versions: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogSource {
    BuiltIn,
    Website,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogView {
    pub source: CatalogSource,
    pub issued_unix: u64,
    pub age_days: u64,
    pub stale: bool,
    pub providers: Vec<ProviderView>,
}

fn refused(what: impl Into<String>) -> OpError {
    OpError::new(ErrorKind::Refused, what.into())
}

fn is_tool_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && v.split('.').count() <= 4
        && v.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn parse(bytes: &[u8], source: CatalogSource, now_ms: u64) -> Result<CatalogView, OpError> {
    let list: Catalog = serde_json::from_slice(bytes)
        .map_err(|e| refused(format!("the AI extension list cannot be read: {e}")))?;
    if list.format != FORMAT {
        return Err(refused(
            "the AI extension list is in a newer format — update ArkadianGuard",
        ));
    }
    if list.providers.len() > MAX_PROVIDERS {
        return Err(refused("the AI extension list has too many entries"));
    }
    let mut seen = BTreeSet::new();
    let mut providers = Vec::new();
    for entry in list.providers {
        let known = adapter(&entry.adapter).ok_or_else(|| {
            refused(format!(
                "the AI extension list names {:?}, which this version of ArkadianGuard cannot run safely — update ArkadianGuard",
                entry.adapter
            ))
        })?;
        if !seen.insert(known.id) {
            return Err(refused(format!(
                "the AI extension list names {} twice",
                known.name
            )));
        }
        if entry.blocked_versions.len() > MAX_BLOCKED
            || !entry.blocked_versions.iter().all(|v| is_tool_version(v))
        {
            return Err(refused(format!(
                "the blocked versions of {} are not version numbers",
                known.name
            )));
        }
        if entry.notes.chars().count() > MAX_NOTES || entry.notes.chars().any(char::is_control) {
            return Err(refused(format!(
                "the notes of {} are not plain text",
                known.name
            )));
        }
        let mut blocked = entry.blocked_versions;
        blocked.sort();
        blocked.dedup();
        providers.push(ProviderView {
            id: known.id.to_owned(),
            name: known.name.to_owned(),
            vendor: known.vendor.to_owned(),
            download_host: known.download_host.to_owned(),
            blocked_versions: blocked,
            notes: entry.notes,
        });
    }
    let issued_ms = list.issued_unix.saturating_mul(1000);
    let age_days = now_ms.saturating_sub(issued_ms) / DAY_MS;
    Ok(CatalogView {
        source,
        issued_unix: list.issued_unix,
        age_days,
        stale: source == CatalogSource::Website
            && (age_days > STALE_DAYS || issued_ms > now_ms.saturating_add(DAY_MS)),
        providers,
    })
}

pub fn built_in(now_ms: u64) -> Result<CatalogView, OpError> {
    parse(EMBEDDED.as_bytes(), CatalogSource::BuiltIn, now_ms)
        .map_err(|e| OpError::new(ErrorKind::Internal, format!("built-in list: {}", e.message)))
}

pub fn judge(
    bytes: &[u8],
    signature: &[u8],
    newest_seen_unix: u64,
    now_ms: u64,
) -> Result<CatalogView, OpError> {
    judge_with(
        &release_store()?,
        bytes,
        signature,
        newest_seen_unix,
        now_ms,
    )
}

pub fn judge_with(
    store: &TrustStore,
    bytes: &[u8],
    signature: &[u8],
    newest_seen_unix: u64,
    now_ms: u64,
) -> Result<CatalogView, OpError> {
    if bytes.len() > MAX_CATALOG_BYTES {
        return Err(refused("the AI extension list is too large"));
    }
    verify_with(store, bytes, signature, NAMESPACE_AI_CATALOG).map_err(|e| {
        refused(format!(
            "the AI extension list failed its signature check, so nothing in it is used: {e}"
        ))
    })?;
    let view = parse(bytes, CatalogSource::Website, now_ms)?;
    if view.issued_unix < newest_seen_unix {
        return Err(refused(
            "this AI extension list is older than one already used on this machine, so it is not used",
        ));
    }
    Ok(view)
}

fn saved_paths(dirs: &crate::appdirs::AppDirs) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = dirs.config.join("ai-extensions");
    (dir.join("catalog.json"), dir.join("catalog.json.sig"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CurrentCatalog {
    pub view: CatalogView,
    pub warnings: Vec<String>,
}

fn release_store() -> Result<TrustStore, OpError> {
    embedded_keys(KeyPurpose::Release).map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))
}

pub fn current(dirs: &crate::appdirs::AppDirs, now_ms: u64) -> Result<CurrentCatalog, OpError> {
    current_with(&release_store()?, dirs, now_ms)
}

pub fn accept_fetched(
    dirs: &crate::appdirs::AppDirs,
    bytes: &[u8],
    signature: &[u8],
    now_ms: u64,
) -> Result<CatalogView, OpError> {
    accept_with(&release_store()?, dirs, bytes, signature, now_ms)
}

fn current_with(
    store: &TrustStore,
    dirs: &crate::appdirs::AppDirs,
    now_ms: u64,
) -> Result<CurrentCatalog, OpError> {
    let built = built_in(now_ms)?;
    let (list, sig) = saved_paths(dirs);
    let mut warnings = Vec::new();
    match (std::fs::read(&list), std::fs::read(&sig)) {
        (Ok(bytes), Ok(signature)) => match judge_with(store, &bytes, &signature, 0, now_ms) {
            Ok(saved) if saved.issued_unix >= built.issued_unix => {
                return Ok(CurrentCatalog {
                    view: saved,
                    warnings,
                });
            }
            Ok(_) => {}
            Err(e) => warnings.push(format!(
                "the saved AI extension list is not used: {} — press \"Check for extensions\"",
                e.message
            )),
        },
        (Err(a), Err(b))
            if a.kind() == std::io::ErrorKind::NotFound
                && b.kind() == std::io::ErrorKind::NotFound => {}
        (a, b) => warnings.push(format!(
            "the saved AI extension list cannot be read ({}) — the built-in list is used",
            [a.err(), b.err()]
                .into_iter()
                .flatten()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join(" · ")
        )),
    }
    Ok(CurrentCatalog {
        view: built,
        warnings,
    })
}

fn accept_with(
    store: &TrustStore,
    dirs: &crate::appdirs::AppDirs,
    bytes: &[u8],
    signature: &[u8],
    now_ms: u64,
) -> Result<CatalogView, OpError> {
    let (list, sig) = saved_paths(dirs);
    let newest_seen = match (std::fs::read(&list), std::fs::read(&sig)) {
        (Ok(b), Ok(s)) => judge_with(store, &b, &s, 0, now_ms).map_or(0, |v| v.issued_unix),
        _ => 0,
    };
    let view = judge_with(store, bytes, signature, newest_seen, now_ms)?;
    let storage = |e: std::io::Error| {
        OpError::new(
            ErrorKind::Storage,
            format!("the AI extension list could not be saved: {e}"),
        )
    };
    if let Some(dir) = list.parent() {
        std::fs::create_dir_all(dir).map_err(storage)?;
    }
    crate::fsutil::write_atomic(&sig, signature).map_err(storage)?;
    crate::fsutil::write_atomic(&list, bytes).map_err(storage)?;
    Ok(view)
}

pub const AUTO_MIN_GAP_MS: u64 = 15 * 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AutoRun {
    pub attempt_ms: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoState {
    pub last_attempt_ms: u64,
    pub last_ok_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoSettings {
    pub auto_check: bool,
}

impl Default for AutoSettings {
    fn default() -> Self {
        AutoSettings { auto_check: true }
    }
}

fn auto_state_path(dirs: &crate::appdirs::AppDirs) -> std::path::PathBuf {
    dirs.state.join("ai-extensions").join("auto-check.json")
}

fn auto_settings_path(dirs: &crate::appdirs::AppDirs) -> std::path::PathBuf {
    dirs.config.join("ai-extensions").join("settings.json")
}

fn read_json<T: for<'de> Deserialize<'de> + Default>(path: &std::path::Path) -> T {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_json<T: Serialize>(path: &std::path::Path, value: &T) -> Result<(), OpError> {
    let storage = |e: String| {
        OpError::new(
            ErrorKind::Storage,
            format!("{} could not be saved: {e}", path.display()),
        )
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| storage(e.to_string()))?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| storage(e.to_string()))?;
    crate::fsutil::write_atomic(path, &bytes).map_err(|e| storage(e.to_string()))
}

pub fn auto_state(dirs: &crate::appdirs::AppDirs) -> AutoState {
    read_json(&auto_state_path(dirs))
}

pub fn save_auto_state(dirs: &crate::appdirs::AppDirs, state: &AutoState) -> Result<(), OpError> {
    write_json(&auto_state_path(dirs), state)
}

pub fn auto_settings(dirs: &crate::appdirs::AppDirs) -> AutoSettings {
    match std::fs::read(auto_settings_path(dirs)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => AutoSettings::default(),
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(AutoSettings { auto_check: false }),
        Err(_) => AutoSettings { auto_check: false },
    }
}

pub fn save_auto_settings(
    dirs: &crate::appdirs::AppDirs,
    settings: &AutoSettings,
) -> Result<(), OpError> {
    write_json(&auto_settings_path(dirs), settings)
}

pub fn auto_due(run: &AutoRun, now_ms: u64) -> bool {
    !run.ok
        && (run.attempt_ms == 0
            || now_ms
                .checked_sub(run.attempt_ms)
                .is_none_or(|gap| gap >= AUTO_MIN_GAP_MS))
}

#[derive(Debug, Clone, Serialize)]
pub struct AutoCheck {
    pub checked: bool,
    pub error: Option<String>,
    pub enabled: bool,
    pub state: AutoState,
}

fn catalog_record(result: &str, detail: Option<String>) -> crate::logs::AuditRecord {
    crate::logs::AuditRecord {
        action: "ai-catalog-check".to_owned(),
        target: Some(crate::update::UPDATE_HOST.to_owned()),
        result: result.to_owned(),
        detail,
        ..crate::logs::AuditRecord::default()
    }
}

pub fn fetch_and_accept(
    env: &crate::ops::Env,
    trigger: &str,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, crate::fetch::FetchFailure>,
) -> Result<CatalogView, OpError> {
    fetch_and_accept_by(env, trigger, fetch, |list, signature| {
        accept_fetched(&env.dirs, list, signature, crate::fsutil::now_unix_ms())
    })
}

fn fetch_and_accept_by(
    env: &crate::ops::Env,
    trigger: &str,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, crate::fetch::FetchFailure>,
    accept: impl FnOnce(&[u8], &[u8]) -> Result<CatalogView, OpError>,
) -> Result<CatalogView, OpError> {
    let host = crate::update::UPDATE_HOST;
    crate::logs::audit(
        &env.dirs,
        env.channel,
        &catalog_record("started", Some(format!("automatic: {trigger}"))),
    )?;
    let fetch_one = |path| {
        fetch(host, path, MAX_CATALOG_BYTES).map_err(|e| {
            crate::fetch::net_error(
                host,
                e,
                "the list of AI extensions is not published on arkadianguard.com",
            )
        })
    };
    let judged = fetch_one(CATALOG_PATH).and_then(|list| {
        let signature = fetch_one(CATALOG_SIGNATURE_PATH)?;
        accept(&list, &signature)
    });
    let ending = match &judged {
        Ok(view) => catalog_record("ok", Some(format!("{} provider(s)", view.providers.len()))),
        Err(e) => catalog_record("failed", Some(e.message.clone())),
    };
    crate::logs::audit(&env.dirs, env.channel, &ending)?;
    judged
}

pub fn auto_view(
    dirs: &crate::appdirs::AppDirs,
    checked: bool,
    error: Option<String>,
) -> AutoCheck {
    AutoCheck {
        checked,
        error,
        enabled: auto_settings(dirs).auto_check,
        state: auto_state(dirs),
    }
}

pub fn auto_check(
    env: &crate::ops::Env,
    run: &std::sync::Mutex<AutoRun>,
    trigger: &str,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, crate::fetch::FetchFailure>,
) -> Result<AutoCheck, OpError> {
    auto_check_by(env, run, trigger, |trigger| {
        fetch_and_accept(env, trigger, fetch)
    })
}

fn auto_check_by(
    env: &crate::ops::Env,
    run: &std::sync::Mutex<AutoRun>,
    trigger: &str,
    fetch_list: impl FnOnce(&str) -> Result<CatalogView, OpError>,
) -> Result<AutoCheck, OpError> {
    if !["start", "page"].contains(&trigger) {
        return Err(OpError::new(
            ErrorKind::Input,
            "unknown reason for checking",
        ));
    }
    let now = crate::fsutil::now_unix_ms();
    {
        let mut run = run
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = auto_settings(&env.dirs).auto_check && auto_due(&run, now);
        if !due {
            drop(run);
            return Ok(auto_view(&env.dirs, false, None));
        }
        run.attempt_ms = now;
    }
    let mut state = auto_state(&env.dirs);
    state.last_attempt_ms = now;
    save_auto_state(&env.dirs, &state)?;
    match fetch_list(trigger) {
        Ok(_) => {
            run.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .ok = true;
            state.last_ok_ms = now;
            save_auto_state(&env.dirs, &state)?;
            Ok(auto_view(&env.dirs, true, None))
        }
        Err(e) => Ok(auto_view(&env.dirs, true, Some(e.message))),
    }
}

pub fn auto_set(env: &crate::ops::Env, enabled: bool) -> Result<AutoCheck, OpError> {
    save_auto_settings(
        &env.dirs,
        &AutoSettings {
            auto_check: enabled,
        },
    )?;
    crate::ai_install::audit(
        env,
        "ai-catalog-auto",
        crate::update::UPDATE_HOST,
        if enabled { "on" } else { "off" },
        None,
    )?;
    Ok(auto_view(&env.dirs, false, None))
}

pub fn version_allowed(view: &CatalogView, provider: &str, version: &str) -> Result<(), OpError> {
    let entry = view
        .providers
        .iter()
        .find(|p| p.id == provider)
        .ok_or_else(|| {
            refused(format!(
                "{provider} is not in the list of checked AI extensions"
            ))
        })?;
    if !is_tool_version(version) {
        return Err(refused(format!(
            "{} reported {version:?}, which is not a version number",
            entry.name
        )));
    }
    if entry.blocked_versions.iter().any(|v| v == version) {
        return Err(refused(format!(
            "{} {version} is blocked: it was found not to work safely with ArkadianGuard — update {}",
            entry.name, entry.name
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::tests::{test_sign, test_signer};

    const NOW: u64 = 1_800_000_000_000;

    fn owner_store(seed: u8) -> (ed25519_dalek::SigningKey, TrustStore) {
        let (signer, public) = test_signer(seed);
        (
            signer,
            TrustStore {
                trusted: vec![public],
                revoked: Vec::new(),
            },
        )
    }

    #[test]
    fn net_1_the_automatic_list_check_is_spaced_out_and_can_be_turned_off() {
        let run = |attempt_ms: u64, ok: bool| AutoRun { attempt_ms, ok };
        assert!(
            auto_due(&AutoRun::default(), NOW),
            "the first check of each run of the program"
        );
        assert!(
            !auto_due(&run(NOW - 1000, true), NOW),
            "once it worked, not again in this run"
        );
        assert!(!auto_due(&run(NOW - 10 * AUTO_MIN_GAP_MS, true), NOW));
        assert!(
            !auto_due(&run(NOW - 1000, false), NOW),
            "a failed try is not repeated at once"
        );
        assert!(
            auto_due(&run(NOW - AUTO_MIN_GAP_MS, false), NOW),
            "a failed try is tried again when the page is opened later"
        );
        assert!(
            auto_due(&run(NOW + 1000, false), NOW),
            "a clock set back never blocks a retry"
        );
        let st = |attempt: u64, ok: u64| AutoState {
            last_attempt_ms: attempt,
            last_ok_ms: ok,
        };
        let home = tempfile::tempdir().unwrap();
        let dirs = crate::appdirs::AppDirs::under(home.path());
        assert_eq!(auto_state(&dirs), AutoState::default());
        assert!(
            auto_settings(&dirs).auto_check,
            "on unless the user turns it off"
        );
        save_auto_state(&dirs, &st(5, 4)).unwrap();
        assert_eq!(auto_state(&dirs), st(5, 4));
        save_auto_settings(&dirs, &AutoSettings { auto_check: false }).unwrap();
        assert!(!auto_settings(&dirs).auto_check);
        std::fs::write(auto_state_path(&dirs), b"{broken").unwrap();
        assert_eq!(auto_state(&dirs), AutoState::default());
        std::fs::write(auto_settings_path(&dirs), b"{\"auto_check\":false,\"x\":1}").unwrap();
        assert!(
            !auto_settings(&dirs).auto_check,
            "an unreadable setting never turns going online back on"
        );
    }

    #[test]
    fn ext_1_a_made_list_passes_the_programs_own_reading_and_a_bad_one_is_refused() {
        let entry = |adapter: &str, blocked: &[&str], notes: &str| Entry {
            adapter: adapter.to_owned(),
            blocked_versions: blocked.iter().map(|v| (*v).to_owned()).collect(),
            notes: notes.to_owned(),
        };
        let issued = NOW / 1000;
        let (text, view) = make_list(
            issued,
            vec![entry(
                " claude-code ",
                &[" 2.1.300 ", "", "2.1.200"],
                " checked 2026-11-06 ",
            )],
            NOW,
        )
        .unwrap();
        assert!(text.ends_with('\n'));
        assert_eq!(view.issued_unix, issued);
        assert_eq!(view.providers.len(), 1);
        assert_eq!(view.providers[0].name, "Claude Code");
        assert_eq!(view.providers[0].download_host, "downloads.claude.ai");
        assert_eq!(view.providers[0].blocked_versions, ["2.1.200", "2.1.300"]);
        assert_eq!(view.providers[0].notes, "checked 2026-11-06");
        assert!(!text.contains("downloads.claude.ai"));
        let (signer, store) = owner_store(7);
        let sig = test_sign(&signer, NAMESPACE_AI_CATALOG, text.as_bytes());
        assert_eq!(
            judge_with(&store, text.as_bytes(), &sig, 0, NOW).unwrap(),
            view
        );
        let (empty, empty_view) = make_list(issued, Vec::new(), NOW).unwrap();
        assert!(empty_view.providers.is_empty() && empty.contains("\"providers\": []"));
        for bad in [
            vec![entry("other-ai", &[], "")],
            vec![entry("claude-code", &[], ""), entry("claude-code", &[], "")],
            vec![entry("claude-code", &["2.x"], "")],
            vec![entry("claude-code", &[], "line\nbreak")],
            vec![entry("claude-code", &[], &"n".repeat(MAX_NOTES + 1))],
        ] {
            assert_eq!(
                make_list(issued, bad, NOW).unwrap_err().kind,
                ErrorKind::Refused
            );
        }
    }

    #[test]
    fn ext_1_the_built_in_list_starts_empty() {
        let view = built_in(NOW).unwrap();
        assert_eq!(view.source, CatalogSource::BuiltIn);
        assert!(view.providers.is_empty());
        assert!(!view.stale);
    }

    #[test]
    fn ext_1_a_signed_list_is_used() {
        let (signer, store) = owner_store(5);
        let issued = (NOW - 3 * DAY_MS) / 1000;
        let list = format!(
            r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code","blocked_versions":["2.1.300","2.1.300"],"notes":"checked"}}]}}"#
        );
        let sig = test_sign(&signer, NAMESPACE_AI_CATALOG, list.as_bytes());
        let view = judge_with(&store, list.as_bytes(), &sig, 0, NOW).unwrap();
        assert_eq!(view.source, CatalogSource::Website);
        assert_eq!(view.providers.len(), 1);
        let p = &view.providers[0];
        assert_eq!(
            (p.name.as_str(), p.vendor.as_str()),
            ("Claude Code", "Anthropic")
        );
        assert_eq!(p.download_host, "downloads.claude.ai");
        assert_eq!(p.blocked_versions, ["2.1.300"]);
        assert_eq!((view.age_days, view.stale), (3, false));
        assert!(version_allowed(&view, "claude-code", "2.1.301").is_ok());
        let blocked = version_allowed(&view, "claude-code", "2.1.300").unwrap_err();
        assert!(blocked.message.contains("blocked"), "{}", blocked.message);
        assert!(version_allowed(&view, "claude-code", "2.1.x").is_err());
        assert!(version_allowed(&view, "other", "1.0.0").is_err());
    }

    #[test]
    fn ext_1_a_list_that_is_not_the_owners_is_refused() {
        let (signer, store) = owner_store(6);
        let issued = (NOW - DAY_MS) / 1000;
        let good = format!(
            r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code"}}]}}"#
        );
        let sig = test_sign(&signer, NAMESPACE_AI_CATALOG, good.as_bytes());
        assert!(judge_with(&store, good.as_bytes(), &sig, 0, NOW).is_ok());
        assert!(judge_with(&store, good.as_bytes(), b"not a signature", 0, NOW).is_err());
        let as_update = test_sign(&signer, crate::signing::NAMESPACE_UPDATE, good.as_bytes());
        assert!(judge_with(&store, good.as_bytes(), &as_update, 0, NOW).is_err());
        let changed = good.replace("claude-code", "claude-codf");
        assert!(judge_with(&store, changed.as_bytes(), &sig, 0, NOW).is_err());
        let (other, _) = owner_store(7);
        let foreign = test_sign(&other, NAMESPACE_AI_CATALOG, good.as_bytes());
        assert!(judge_with(&store, good.as_bytes(), &foreign, 0, NOW).is_err());
        let signed = |text: &str| test_sign(&signer, NAMESPACE_AI_CATALOG, text.as_bytes());
        for bad in [
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"evil-ai"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code","download_host":"evil.example"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code","name":"x"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code"}},{{"adapter":"claude-code"}}]}}"#
            ),
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code","blocked_versions":["latest"]}}]}}"#
            ),
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code","notes":"a\u001bb"}}]}}"#
            ),
            format!(r#"{{"format":2,"issued_unix":{issued},"providers":[]}}"#),
            r#"{"format":1,"providers":[]}"#.to_owned(),
        ] {
            assert!(
                judge_with(&store, bad.as_bytes(), &signed(&bad), 0, NOW).is_err(),
                "{bad}"
            );
        }
        assert!(judge_with(&store, good.as_bytes(), &sig, issued + 1, NOW).is_err());
        assert!(judge_with(&store, good.as_bytes(), &sig, issued, NOW).is_ok());
        let big = vec![b' '; MAX_CATALOG_BYTES + 1];
        assert!(judge_with(&store, &big, &signed(""), 0, NOW).is_err());
        let later = NOW + 100 * DAY_MS;
        assert!(
            judge_with(&store, good.as_bytes(), &sig, 0, later)
                .unwrap()
                .stale
        );
    }

    #[test]
    fn ext_1_the_saved_list_is_checked_again_and_never_goes_back() {
        let home = tempfile::tempdir().unwrap();
        let dirs = crate::appdirs::AppDirs::under(home.path());
        let (signer, store) = owner_store(8);
        let list = |issued: u64, notes: &str| {
            format!(
                r#"{{"format":1,"issued_unix":{issued},"providers":[{{"adapter":"claude-code","notes":"{notes}"}}]}}"#
            )
        };
        let signed = |text: &str| test_sign(&signer, NAMESPACE_AI_CATALOG, text.as_bytes());
        let first = current_with(&store, &dirs, NOW).unwrap();
        assert_eq!(
            (first.view.source, first.view.providers.len()),
            (CatalogSource::BuiltIn, 0)
        );
        assert!(first.warnings.is_empty());
        let issued = (NOW - DAY_MS) / 1000;
        let new = list(issued, "new");
        accept_with(&store, &dirs, new.as_bytes(), &signed(&new), NOW).unwrap();
        let now = current_with(&store, &dirs, NOW).unwrap();
        assert_eq!(now.view.source, CatalogSource::Website);
        assert_eq!(now.view.providers[0].notes, "new");
        let old = list(issued - 10, "old");
        assert!(accept_with(&store, &dirs, old.as_bytes(), &signed(&old), NOW).is_err());
        assert_eq!(
            current_with(&store, &dirs, NOW).unwrap().view.providers[0].notes,
            "new"
        );
        assert!(accept_with(&store, &dirs, b"{}", &signed("{}"), NOW).is_err());
        assert_eq!(
            current_with(&store, &dirs, NOW).unwrap().view.providers[0].notes,
            "new"
        );
        let (path, _) = saved_paths(&dirs);
        std::fs::write(&path, list(issued, "changed")).unwrap();
        let after = current_with(&store, &dirs, NOW).unwrap();
        assert_eq!(after.view.source, CatalogSource::BuiltIn);
        assert_eq!(after.warnings.len(), 1, "{:?}", after.warnings);
        assert!(path.is_file());
    }

    #[test]
    fn arc_1_the_list_check_fetches_through_a_callback_and_is_logged() {
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let (signer, store) = owner_store(9);
        let list = format!(
            r#"{{"format":1,"issued_unix":{},"providers":[{{"adapter":"claude-code","notes":"n"}}]}}"#,
            (NOW - DAY_MS) / 1000
        );
        let sig = test_sign(&signer, NAMESPACE_AI_CATALOG, list.as_bytes());
        let answer = |host: &str, path: &str, max: usize| {
            assert_eq!((host, max), (crate::update::UPDATE_HOST, MAX_CATALOG_BYTES));
            match path {
                CATALOG_PATH => Ok(list.clone().into_bytes()),
                CATALOG_SIGNATURE_PATH => Ok(sig.clone()),
                _ => Err(crate::fetch::FetchFailure::Status(404)),
            }
        };
        let view = fetch_and_accept_by(env, "start", answer, |l, g| {
            accept_with(&store, &env.dirs, l, g, NOW)
        })
        .unwrap();
        assert_eq!(view.providers.len(), 1);
        assert_eq!(
            crate::fetch::audit_count(env, "ai-catalog-check", "started"),
            1
        );
        assert_eq!(crate::fetch::audit_count(env, "ai-catalog-check", "ok"), 1);
        assert!(
            crate::fetch::audit_lines(env)
                .iter()
                .any(|l| l.contains("automatic: start"))
        );
        let missing = fetch_and_accept(env, "page", |_, _, _| {
            Err(crate::fetch::FetchFailure::Status(404))
        })
        .unwrap_err();
        assert_eq!(missing.kind, ErrorKind::NotFound);
        assert_eq!(
            missing.message,
            "the list of AI extensions is not published on arkadianguard.com (arkadianguard.com answered 404)"
        );
        assert!(
            fetch_and_accept(env, "page", answer).is_err(),
            "a list signed by a key the program does not hold is refused"
        );
        assert_eq!(
            crate::fetch::audit_count(env, "ai-catalog-check", "failed"),
            2
        );
    }

    #[test]
    fn arc_1_the_automatic_check_decides_in_core_when_to_go_online() {
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let run = std::sync::Mutex::new(AutoRun::default());
        let calls = std::cell::Cell::new(0);
        let wrong = auto_check_by(env, &run, "later", |_| unreachable!()).unwrap_err();
        assert_eq!(wrong.kind, ErrorKind::Input);
        assert_eq!(wrong.message, "unknown reason for checking");
        let failed = auto_check_by(env, &run, "start", |trigger| {
            assert_eq!(trigger, "start");
            calls.set(calls.get() + 1);
            Err(OpError::new(ErrorKind::Network, "offline"))
        })
        .unwrap();
        assert!(failed.checked && failed.enabled);
        assert_eq!(failed.error.as_deref(), Some("offline"));
        assert!(failed.state.last_attempt_ms > 0 && failed.state.last_ok_ms == 0);
        let soon = auto_check_by(env, &run, "page", |_| {
            calls.set(calls.get() + 1);
            built_in(NOW)
        })
        .unwrap();
        assert!(!soon.checked, "a failed try is not repeated at once");
        run.lock().unwrap().attempt_ms = 1;
        let worked = auto_check_by(env, &run, "page", |_| {
            calls.set(calls.get() + 1);
            built_in(NOW)
        })
        .unwrap();
        assert!(worked.checked && worked.error.is_none());
        assert!(worked.state.last_ok_ms > 0);
        assert!(run.lock().unwrap().ok);
        let again = auto_check_by(env, &run, "page", |_| unreachable!()).unwrap();
        assert!(!again.checked, "once it worked, not again in this run");
        assert_eq!(calls.get(), 2);
        let off = auto_set(env, false).unwrap();
        assert!(!off.enabled && !off.checked);
        assert_eq!(crate::fetch::audit_count(env, "ai-catalog-auto", "off"), 1);
        let fresh = std::sync::Mutex::new(AutoRun::default());
        let skipped = auto_check_by(env, &fresh, "start", |_| unreachable!()).unwrap();
        assert!(!skipped.checked, "turned off: never online");
        assert!(auto_set(env, true).unwrap().enabled);
        assert_eq!(crate::fetch::audit_count(env, "ai-catalog-auto", "on"), 1);
    }
}
