use crate::ai_catalog::{self, CatalogView};
use crate::appdirs::AppDirs;
use crate::fetch::{FetchFailure, download_error, net_error};
use crate::logs::{self, AuditRecord};
use crate::ops::{Env, ErrorKind, OpError};
use crate::process_plan::{ProcessOutcome, ProcessPlan, StdinPlan, first_lines};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PROVIDER: &str = "claude-code";
pub const RELEASES: &str = "/claude-code-releases";
pub const MAX_VERSION_BYTES: usize = 64;
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_BINARY_BYTES: usize = 1024 * 1024 * 1024;
pub const EXPECTED_SIGNER: &str = "Anthropic, PBC";
pub const DOWNLOAD_TIME_LIMIT: Duration = Duration::from_secs(30 * 60);
const FORMAT: u32 = 1;

pub fn platform() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "win32-arm64"
    } else {
        "win32-x64"
    }
}

pub fn latest_path() -> String {
    format!("{RELEASES}/latest")
}

pub fn manifest_path(version: &str) -> String {
    format!("{RELEASES}/{version}/manifest.json")
}

pub fn binary_path(version: &str) -> String {
    format!("{RELEASES}/{version}/{}/claude.exe", platform())
}

fn refused(what: impl Into<String>) -> OpError {
    OpError::new(ErrorKind::Refused, what.into())
}

fn storage(what: &str, e: std::io::Error) -> OpError {
    OpError::new(ErrorKind::Storage, format!("{what}: {e}"))
}

fn is_release_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && v.len() <= 32
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn parse_latest(bytes: &[u8]) -> Result<String, OpError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| refused("the vendor's latest version is not text"))?
        .trim();
    if !is_release_version(text) {
        return Err(refused(
            "the vendor did not answer with a version number (the download service may be unreachable from here)",
        ));
    }
    Ok(text.to_owned())
}

#[derive(Deserialize)]
struct Manifest {
    version: String,
    platforms: BTreeMap<String, Platform>,
}

#[derive(Deserialize)]
struct Platform {
    binary: String,
    checksum: String,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Expected {
    pub version: String,
    pub sha256: String,
    pub size: u64,
}

pub fn parse_manifest(bytes: &[u8], version: &str) -> Result<Expected, OpError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(refused("the vendor's checksum list is too large"));
    }
    let manifest: Manifest = serde_json::from_slice(bytes)
        .map_err(|e| refused(format!("the vendor's checksum list cannot be read: {e}")))?;
    if manifest.version != version {
        return Err(refused(format!(
            "the vendor's checksum list is for {}, not {version}",
            manifest.version
        )));
    }
    let entry = manifest.platforms.get(platform()).ok_or_else(|| {
        refused(format!(
            "the vendor publishes no {} file for this version",
            platform()
        ))
    })?;
    if entry.binary != "claude.exe" {
        return Err(refused(format!(
            "the vendor's file is named {:?}, not claude.exe",
            entry.binary
        )));
    }
    if !crate::digest::is_sha256_hex(&entry.checksum) {
        return Err(refused("the vendor's checksum is not a SHA-256"));
    }
    if entry.size == 0 || entry.size > MAX_BINARY_BYTES as u64 {
        return Err(refused("the vendor's file size is not believable"));
    }
    Ok(Expected {
        version: version.to_owned(),
        sha256: entry.checksum.to_ascii_lowercase(),
        size: entry.size,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledVersion {
    pub version: String,
    pub sha256: String,
    pub installed_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderState {
    pub active: Option<String>,
    pub versions: Vec<InstalledVersion>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    format: u32,
    providers: BTreeMap<String, ProviderState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledProvider {
    pub id: String,
    pub name: String,
    pub vendor: String,
    pub state: ProviderState,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledView {
    pub providers: Vec<InstalledProvider>,
    pub warnings: Vec<String>,
}

fn root(dirs: &AppDirs) -> PathBuf {
    dirs.state.join("ai-extensions")
}

fn registry_path(dirs: &AppDirs) -> PathBuf {
    dirs.config.join("ai-extensions").join("installed.json")
}

pub fn download_dir(dirs: &AppDirs) -> Result<PathBuf, OpError> {
    let dir = root(dirs).join("downloads");
    std::fs::create_dir_all(&dir).map_err(|e| storage("the download folder cannot be made", e))?;
    Ok(dir)
}

pub fn binary(dirs: &AppDirs, provider: &str, version: &str) -> PathBuf {
    root(dirs).join(provider).join(version).join("claude.exe")
}

pub fn checked_binary(
    dirs: &AppDirs,
    provider: &str,
    version: &str,
    signer: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<PathBuf, OpError> {
    let refused = |what: String| OpError::new(ErrorKind::Refused, what);
    let reg = read_registry(dirs).map_err(refused)?;
    let recorded = reg
        .providers
        .get(provider)
        .and_then(|p| p.versions.iter().find(|v| v.version == version))
        .ok_or_else(|| {
            refused(format!(
                "{provider} {version} is not in the list of installed AI extensions"
            ))
        })?;
    let path = binary(dirs, provider, version);
    let sha = sha256_file(&path)?;
    if sha != recorded.sha256 {
        return Err(refused(format!(
            "{} changed after it was installed (its SHA-256 is not the one checked at install), so it is not started — remove it and install it again",
            path.display()
        )));
    }
    match signer(&path) {
        Ok(name) if name == EXPECTED_SIGNER => Ok(path),
        Ok(name) => Err(refused(format!(
            "{} is signed by {name:?}, not {EXPECTED_SIGNER:?}, so it is not started",
            path.display()
        ))),
        Err(e) => Err(refused(format!(
            "the Windows signature of {} cannot be confirmed ({e}), so it is not started",
            path.display()
        ))),
    }
}

fn read_registry(dirs: &AppDirs) -> Result<Registry, String> {
    match std::fs::read(registry_path(dirs)) {
        Ok(bytes) => {
            let reg: Registry = serde_json::from_slice(&bytes)
                .map_err(|e| format!("the list of installed AI extensions cannot be read: {e}"))?;
            if reg.format != FORMAT {
                return Err("the list of installed AI extensions is in another format".to_owned());
            }
            Ok(reg)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry {
            format: FORMAT,
            providers: BTreeMap::new(),
        }),
        Err(e) => Err(format!(
            "the list of installed AI extensions cannot be read: {e}"
        )),
    }
}

fn registry_for_write(dirs: &AppDirs, now_ms: u64) -> Result<Registry, OpError> {
    match read_registry(dirs) {
        Ok(reg) => Ok(reg),
        Err(_) => {
            let path = registry_path(dirs);
            let aside = path.with_file_name(format!("installed.json.broken-{now_ms}"));
            std::fs::rename(&path, &aside).map_err(|e| {
                storage(
                    "the broken list of installed AI extensions cannot be set aside",
                    e,
                )
            })?;
            Ok(Registry {
                format: FORMAT,
                providers: BTreeMap::new(),
            })
        }
    }
}

fn write_registry(dirs: &AppDirs, reg: &Registry) -> Result<(), OpError> {
    let path = registry_path(dirs);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| storage("the AI extension settings folder cannot be made", e))?;
    }
    let bytes = serde_json::to_vec_pretty(reg)
        .map_err(|e| OpError::new(ErrorKind::Internal, e.to_string()))?;
    crate::fsutil::write_atomic(&path, &bytes)
        .map_err(|e| storage("the list of installed AI extensions cannot be saved", e))
}

pub fn installed(dirs: &AppDirs) -> InstalledView {
    let mut warnings = Vec::new();
    let reg = read_registry(dirs).unwrap_or_else(|e| {
        warnings.push(e);
        Registry::default()
    });
    let mut providers = Vec::new();
    for (id, state) in reg.providers {
        let Some(adapter) = ai_catalog::adapter(&id) else {
            warnings.push(format!(
                "{id} is installed but this version of ArkadianGuard cannot run it"
            ));
            continue;
        };
        let missing = state
            .versions
            .iter()
            .filter(|v| !binary(dirs, &id, &v.version).is_file())
            .map(|v| v.version.clone())
            .collect();
        providers.push(InstalledProvider {
            id: id.clone(),
            name: adapter.name.to_owned(),
            vendor: adapter.vendor.to_owned(),
            state,
            missing,
        });
    }
    InstalledView {
        providers,
        warnings,
    }
}

pub fn sha256_file(path: &Path) -> Result<String, OpError> {
    let mut file =
        std::fs::File::open(path).map_err(|e| storage("the downloaded file cannot be read", e))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|e| storage("the downloaded file cannot be read", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn finish_install(
    dirs: &AppDirs,
    catalog: &CatalogView,
    expected: &Expected,
    downloaded: &Path,
    signer: Result<String, String>,
    now_ms: u64,
) -> Result<InstalledVersion, OpError> {
    ai_catalog::version_allowed(catalog, PROVIDER, &expected.version)?;
    let size = std::fs::metadata(downloaded)
        .map_err(|e| storage("the downloaded file cannot be read", e))?
        .len();
    if size != expected.size {
        return Err(refused(format!(
            "the downloaded file is {size} bytes, the vendor lists {} — nothing was installed",
            expected.size
        )));
    }
    let sha = sha256_file(downloaded)?;
    if sha != expected.sha256 {
        return Err(refused(
            "the downloaded file does not match the vendor's checksum — nothing was installed",
        ));
    }
    match signer {
        Ok(name) if name == EXPECTED_SIGNER => {}
        Ok(name) => {
            return Err(refused(format!(
                "the downloaded file is signed by {name:?}, not {EXPECTED_SIGNER:?} — nothing was installed"
            )));
        }
        Err(e) => {
            return Err(refused(format!(
                "the downloaded file's Windows signature does not pass ({e}) — nothing was installed"
            )));
        }
    }
    let target = binary(dirs, PROVIDER, &expected.version);
    if target.exists() {
        if sha256_file(&target)? != sha {
            return Err(refused(format!(
                "{} already holds a different file — it is left as it is and nothing was installed",
                target.display()
            )));
        }
        let _ = std::fs::remove_file(downloaded);
    } else {
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| storage("the install folder cannot be made", e))?;
        }
        std::fs::rename(downloaded, &target)
            .map_err(|e| storage("the file cannot be put in place", e))?;
    }
    let mut reg = registry_for_write(dirs, now_ms)?;
    let state = reg.providers.entry(PROVIDER.to_owned()).or_default();
    let entry = InstalledVersion {
        version: expected.version.clone(),
        sha256: sha,
        installed_unix: now_ms / 1000,
    };
    state.versions.retain(|v| v.version != entry.version);
    state.versions.push(entry.clone());
    state.active = Some(entry.version.clone());
    write_registry(dirs, &reg)?;
    Ok(entry)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemovePlan {
    pub plan_id: String,
    pub provider: String,
    pub versions: Vec<String>,
    pub moved_to: String,
}

fn state_id(state: &ProviderState) -> String {
    crate::digest::sha256_hex(serde_json::to_string(state).unwrap_or_default().as_bytes())[..16]
        .to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstallPlan {
    pub plan_id: String,
    pub provider: String,
    pub name: String,
    pub vendor: String,
    pub version: String,
    pub size: u64,
    pub host: String,
}

pub fn install_plan(expected: &Expected) -> Result<InstallPlan, OpError> {
    let adapter = ai_catalog::adapter(PROVIDER)
        .ok_or_else(|| OpError::new(ErrorKind::Internal, "no adapter".to_owned()))?;
    let id = crate::digest::sha256_hex(
        format!("{}:{}:{}", expected.version, expected.sha256, expected.size).as_bytes(),
    );
    Ok(InstallPlan {
        plan_id: id[..16].to_owned(),
        provider: PROVIDER.to_owned(),
        name: adapter.name.to_owned(),
        vendor: adapter.vendor.to_owned(),
        version: expected.version.clone(),
        size: expected.size,
        host: adapter.download_host.to_owned(),
    })
}

pub fn windows_signer(path: &Path) -> Result<String, String> {
    arkguard_winsec::signer_of(path).map_err(|e| e.to_string())
}

pub fn remove_plan(dirs: &AppDirs, provider: &str, now_ms: u64) -> Result<RemovePlan, OpError> {
    let reg = read_registry(dirs).map_err(refused)?;
    let state = reg
        .providers
        .get(provider)
        .ok_or_else(|| refused(format!("{provider} is not installed")))?;
    Ok(RemovePlan {
        plan_id: state_id(state),
        provider: provider.to_owned(),
        versions: state.versions.iter().map(|v| v.version.clone()).collect(),
        moved_to: root(dirs)
            .join("removed")
            .join(format!("{provider}-{now_ms}"))
            .display()
            .to_string(),
    })
}

pub fn remove(
    dirs: &AppDirs,
    provider: &str,
    plan_id: &str,
    now_ms: u64,
) -> Result<String, OpError> {
    let mut reg = read_registry(dirs).map_err(refused)?;
    let state = reg
        .providers
        .get(provider)
        .ok_or_else(|| refused(format!("{provider} is not installed")))?;
    if state_id(state) != plan_id {
        return Err(refused(
            "what is installed changed since the preview — look again",
        ));
    }
    let from = root(dirs).join(provider);
    let to = root(dirs)
        .join("removed")
        .join(format!("{provider}-{now_ms}"));
    if from.exists() {
        std::fs::create_dir_all(root(dirs).join("removed"))
            .map_err(|e| storage("the folder for removed AI extensions cannot be made", e))?;
        std::fs::rename(&from, &to)
            .map_err(|e| storage("the AI extension cannot be moved aside", e))?;
    }
    reg.providers.remove(provider);
    write_registry(dirs, &reg)?;
    Ok(to.display().to_string())
}

fn disabled_path(dirs: &AppDirs) -> PathBuf {
    dirs.config.join("ai-extensions").join("disabled.json")
}

pub fn is_disabled(dirs: &AppDirs, provider: &str) -> bool {
    match std::fs::read(disabled_path(dirs)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Ok(bytes) => serde_json::from_slice::<Vec<String>>(&bytes)
            .map(|ids| ids.iter().any(|i| i == provider))
            .unwrap_or(true),
        Err(_) => true,
    }
}

pub fn set_disabled(dirs: &AppDirs, provider: &str, disabled: bool) -> Result<(), OpError> {
    let path = disabled_path(dirs);
    let storage = |e: String| OpError::new(ErrorKind::Storage, format!("{}: {e}", path.display()));
    let mut ids: Vec<String> = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    ids.retain(|i| i != provider);
    if disabled {
        ids.push(provider.to_owned());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| storage(e.to_string()))?;
    }
    let bytes = serde_json::to_vec_pretty(&ids).map_err(|e| storage(e.to_string()))?;
    crate::fsutil::write_atomic(&path, &bytes).map_err(|e| storage(e.to_string()))
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Account {
    pub logged_in: bool,
    pub email: Option<String>,
    pub organization: Option<String>,
    pub plan: Option<String>,
    pub method: Option<String>,
    pub provider: Option<String>,
    pub expires: Option<String>,
}

pub fn parse_account(bytes: &[u8]) -> Result<Account, OpError> {
    let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| {
        OpError::new(
            ErrorKind::Storage,
            "Claude Code did not report its sign-in status in a form ArkadianGuard reads"
                .to_owned(),
        )
    })?;
    let text = |k: &str| {
        v.get(k)
            .and_then(serde_json::Value::as_str)
            .map(|s| s.chars().take(200).collect::<String>())
            .filter(|s| !s.is_empty())
    };
    let logged_in = v
        .get("loggedIn")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            OpError::new(
                ErrorKind::Storage,
                "Claude Code did not say whether you are signed in".to_owned(),
            )
        })?;
    Ok(Account {
        logged_in,
        email: text("email"),
        organization: text("orgName"),
        plan: text("subscriptionType"),
        method: text("authMethod"),
        provider: text("apiProvider"),
        expires: text("loginExpiresAt"),
    })
}

pub fn audit(
    env: &Env,
    action: &str,
    target: &str,
    result: &str,
    detail: Option<String>,
) -> Result<(), OpError> {
    let record = AuditRecord {
        action: action.to_owned(),
        target: Some(target.to_owned()),
        result: result.to_owned(),
        detail,
        ..AuditRecord::default()
    };
    logs::audit(&env.dirs, env.channel, &record)?;
    Ok(())
}

pub fn unknown_extension() -> OpError {
    OpError::new(ErrorKind::Input, "unknown AI extension")
}

pub fn known(provider: &str) -> Result<&str, OpError> {
    if provider == PROVIDER {
        Ok(provider)
    } else {
        Err(unknown_extension())
    }
}

pub fn ensure_enabled(dirs: &AppDirs, provider: &str) -> Result<(), OpError> {
    if is_disabled(dirs, provider) {
        return Err(refused(
            "Claude Code is turned off on the Extensions page — turn it on there first",
        ));
    }
    Ok(())
}

pub fn checked_host(dirs: &AppDirs, provider: &str) -> Result<(CatalogView, String), OpError> {
    let catalog = ai_catalog::current(dirs, crate::fsutil::now_unix_ms())?.view;
    let entry = catalog
        .providers
        .iter()
        .find(|p| p.id == provider)
        .ok_or_else(|| {
            refused(format!(
                "{provider} is not in the list of checked AI extensions"
            ))
        })?;
    let host = entry.download_host.clone();
    Ok((catalog, host))
}

pub fn plan(
    env: &Env,
    provider: &str,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, FetchFailure>,
) -> Result<(InstallPlan, Expected), OpError> {
    let provider = known(provider)?;
    let (catalog, host) = checked_host(&env.dirs, provider)?;
    plan_with(env, provider, &catalog, &host, fetch)
}

pub fn plan_with(
    env: &Env,
    provider: &str,
    catalog: &CatalogView,
    host: &str,
    fetch: impl Fn(&str, &str, usize) -> Result<Vec<u8>, FetchFailure>,
) -> Result<(InstallPlan, Expected), OpError> {
    audit(env, "ai-install-plan", host, "started", None)?;
    let fetch_one = |path: &str, max| {
        fetch(host, path, max).map_err(|e| {
            net_error(
                host,
                e,
                "the file was not found on the maker's download site",
            )
        })
    };
    let planned = fetch_one(&latest_path(), MAX_VERSION_BYTES)
        .and_then(|bytes| parse_latest(&bytes))
        .and_then(|version| {
            ai_catalog::version_allowed(catalog, provider, &version)?;
            let manifest = fetch_one(&manifest_path(&version), MAX_MANIFEST_BYTES)?;
            parse_manifest(&manifest, &version)
        })
        .and_then(|expected| install_plan(&expected).map(|plan| (plan, expected)));
    let ending = match &planned {
        Ok((plan, _)) => (
            "ok",
            Some(format!(
                "{} {} · {} bytes",
                plan.name, plan.version, plan.size
            )),
        ),
        Err(e) => ("failed", Some(e.message.clone())),
    };
    audit(env, "ai-install-plan", host, ending.0, ending.1)?;
    planned
}

pub fn install(
    env: &Env,
    expected: &Expected,
    download: impl FnOnce(&str, &str, usize, Duration, &Path) -> Result<(), FetchFailure>,
    signer: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<InstalledVersion, OpError> {
    let (catalog, host) = checked_host(&env.dirs, PROVIDER)?;
    install_with(env, &catalog, &host, expected, download, signer)
}

pub fn install_with(
    env: &Env,
    catalog: &CatalogView,
    host: &str,
    expected: &Expected,
    download: impl FnOnce(&str, &str, usize, Duration, &Path) -> Result<(), FetchFailure>,
    signer: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<InstalledVersion, OpError> {
    let now = crate::fsutil::now_unix_ms();
    let dest =
        download_dir(&env.dirs)?.join(format!("{}-{}-{now}.part", PROVIDER, expected.version));
    audit(
        env,
        "ai-install",
        host,
        "started",
        Some(expected.version.clone()),
    )?;
    let installed = download(
        host,
        &binary_path(&expected.version),
        MAX_BINARY_BYTES,
        DOWNLOAD_TIME_LIMIT,
        &dest,
    )
    .map_err(|e| download_error(host, &e))
    .and_then(|()| {
        let signed_by = signer(&dest);
        finish_install(&env.dirs, catalog, expected, &dest, signed_by, now)
    });
    if installed.is_err() && dest.exists() {
        let _ = std::fs::remove_file(&dest);
    }
    let ending = match &installed {
        Ok(v) => ("ok", Some(format!("{} sha256 {}", v.version, v.sha256))),
        Err(e) => ("failed", Some(e.message.clone())),
    };
    audit(env, "ai-install", host, ending.0, ending.1)?;
    installed
}

pub fn active_checked_binary(dirs: &AppDirs, provider: &str) -> Result<(String, PathBuf), OpError> {
    active_checked(
        dirs,
        provider,
        "Claude Code is not installed in ArkadianGuard",
        || Ok(ai_catalog::current(dirs, crate::fsutil::now_unix_ms())?.view),
        windows_signer,
    )
}

pub(crate) fn active_checked(
    dirs: &AppDirs,
    provider: &str,
    missing: &str,
    catalog: impl FnOnce() -> Result<CatalogView, OpError>,
    signer: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<(String, PathBuf), OpError> {
    let provider = known(provider)?;
    let version = installed(dirs)
        .providers
        .iter()
        .find(|p| p.id == provider)
        .and_then(|p| p.state.active.clone())
        .ok_or_else(|| OpError::new(ErrorKind::NotFound, missing.to_owned()))?;
    ai_catalog::version_allowed(&catalog()?, provider, &version)?;
    let exe = checked_binary(dirs, provider, &version, signer)?;
    Ok((version, exe))
}

fn claude_plan(dirs: &AppDirs, exe: &Path, args: &[&str], stdin: StdinPlan) -> ProcessPlan {
    ProcessPlan {
        program: exe.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
        cwd: dirs.state.clone(),
        env_remove: crate::agent_adapter::REMOVED_ENV
            .iter()
            .map(OsString::from)
            .collect(),
        env: Vec::new(),
        stdin,
    }
}

pub fn auth_plan(dirs: &AppDirs, exe: &Path, args: &[&str]) -> ProcessPlan {
    let mut all = vec!["auth"];
    all.extend_from_slice(args);
    claude_plan(dirs, exe, &all, StdinPlan::Null)
}

pub fn sign_in_plan(dirs: &AppDirs, exe: &Path) -> ProcessPlan {
    claude_plan(dirs, exe, &["auth", "login"], StdinPlan::Inherit)
}

pub fn auth_result(finished: std::io::Result<ProcessOutcome>) -> Result<Vec<u8>, OpError> {
    let out = finished.map_err(|e| {
        OpError::new(
            ErrorKind::Storage,
            format!("Claude Code did not finish ({e})"),
        )
    })?;
    if out.success {
        Ok(out.stdout)
    } else {
        Err(refused(format!(
            "Claude Code: {}",
            first_lines(&out.stderr, 3)
        )))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ext_5_the_sign_in_status_is_read_strictly_and_an_extension_can_be_turned_off() {
        let ok = br#"{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty","email":"a@example.invalid","orgName":"Org","subscriptionType":"max","loginExpiresAt":"2026-12-01T00:00:00Z"}"#;
        let a = parse_account(ok).unwrap();
        assert!(a.logged_in);
        assert_eq!(a.plan.as_deref(), Some("max"));
        assert_eq!(a.email.as_deref(), Some("a@example.invalid"));
        let out = parse_account(br#"{"loggedIn":false}"#).unwrap();
        assert!(!out.logged_in && out.email.is_none());
        assert!(parse_account(b"not json").is_err());
        assert!(parse_account(br#"{"email":"x"}"#).is_err());
        let dir = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(dir.path());
        assert!(!is_disabled(&dirs, PROVIDER));
        set_disabled(&dirs, PROVIDER, true).unwrap();
        assert!(is_disabled(&dirs, PROVIDER));
        set_disabled(&dirs, PROVIDER, false).unwrap();
        assert!(!is_disabled(&dirs, PROVIDER));
        std::fs::write(disabled_path(&dirs), b"{broken").unwrap();
        assert!(
            is_disabled(&dirs, PROVIDER),
            "an unreadable setting counts as off"
        );
    }

    use super::*;
    use crate::ai_catalog::{CatalogSource, ProviderView};

    const NOW: u64 = 1_800_000_000_000;

    fn catalog(blocked: &[&str]) -> CatalogView {
        CatalogView {
            source: CatalogSource::Website,
            issued_unix: 1,
            age_days: 0,
            stale: false,
            providers: vec![ProviderView {
                id: PROVIDER.to_owned(),
                name: "Claude Code".to_owned(),
                vendor: "Anthropic".to_owned(),
                download_host: "downloads.claude.ai".to_owned(),
                blocked_versions: blocked.iter().map(|s| (*s).to_owned()).collect(),
                notes: String::new(),
            }],
        }
    }

    fn fake(dirs: &AppDirs, bytes: &[u8]) -> (PathBuf, Expected) {
        let dir = download_dir(dirs).unwrap();
        let path = dir.join(format!("d-{}", crate::digest::sha256_hex(bytes)));
        std::fs::write(&path, bytes).unwrap();
        let expected = Expected {
            version: "2.1.89".to_owned(),
            sha256: crate::digest::sha256_hex(bytes),
            size: bytes.len() as u64,
        };
        (path, expected)
    }

    #[test]
    fn ext_2_the_installed_file_is_checked_again_before_every_start() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let signed = |_: &Path| Ok(EXPECTED_SIGNER.to_owned());
        assert!(checked_binary(&dirs, PROVIDER, "2.1.89", signed).is_err());
        let (path, expected) = fake(&dirs, b"claude binary");
        finish_install(
            &dirs,
            &catalog(&[]),
            &expected,
            &path,
            Ok(EXPECTED_SIGNER.to_owned()),
            NOW,
        )
        .unwrap();
        let good = checked_binary(&dirs, PROVIDER, "2.1.89", signed).unwrap();
        assert_eq!(good, binary(&dirs, PROVIDER, "2.1.89"));
        let other = checked_binary(&dirs, PROVIDER, "2.1.89", |_| Ok("Someone Else".to_owned()));
        assert!(other.unwrap_err().message.contains("Someone Else"));
        let unsigned = checked_binary(&dirs, PROVIDER, "2.1.89", |_| Err("not signed".to_owned()));
        assert_eq!(unsigned.unwrap_err().kind, ErrorKind::Refused);
        assert!(checked_binary(&dirs, PROVIDER, "2.1.90", signed).is_err());
        std::fs::write(&good, b"claude binarY").unwrap();
        let changed = checked_binary(&dirs, PROVIDER, "2.1.89", signed).unwrap_err();
        assert!(changed.message.contains("changed after it was installed"));
    }

    #[test]
    fn ext_2_the_vendor_answers_are_read_strictly() {
        assert_eq!(parse_latest(b"2.1.89\n").unwrap(), "2.1.89");
        for bad in [
            &b"<html>"[..],
            b"",
            b"2.1",
            b"2.1.89-beta",
            b"latest",
            &[0xff, 0xfe],
        ] {
            assert!(parse_latest(bad).is_err(), "{bad:?}");
        }
        let sha = "a".repeat(64);
        let good = format!(
            r#"{{"version":"2.1.89","buildDate":"x","platforms":{{"{p}":{{"binary":"claude.exe","checksum":"{sha}","size":10}}}}}}"#,
            p = platform()
        );
        let e = parse_manifest(good.as_bytes(), "2.1.89").unwrap();
        assert_eq!((e.sha256.as_str(), e.size), (sha.as_str(), 10));
        assert!(parse_manifest(good.as_bytes(), "2.1.90").is_err());
        assert!(parse_manifest(good.replace("claude.exe", "x.exe").as_bytes(), "2.1.89").is_err());
        assert!(parse_manifest(good.replace(&sha, "00").as_bytes(), "2.1.89").is_err());
        assert!(
            parse_manifest(
                good.replace("\"size\":10", "\"size\":0").as_bytes(),
                "2.1.89"
            )
            .is_err()
        );
        assert!(
            parse_manifest(good.replace(platform(), "linux-x64").as_bytes(), "2.1.89").is_err()
        );
        assert!(parse_manifest(b"not json", "2.1.89").is_err());
    }

    #[test]
    fn ext_2_the_vendors_real_checksum_list_is_read() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/claude-code/manifest-2.1.89.json");
        let bytes = std::fs::read(path).unwrap();
        let e = parse_manifest(&bytes, "2.1.89").unwrap();
        assert_eq!(e.version, "2.1.89");
        if platform() == "win32-x64" {
            assert_eq!(
                e.sha256,
                "2e312000b538f11d13f1dfc52d4131996895b9a07bd8897d8f9153635d4ea092"
            );
            assert_eq!(e.size, 238_557_856);
        }
        assert!(parse_manifest(&bytes, "2.1.90").is_err());
        assert_eq!(parse_latest(b"2.1.318").unwrap(), "2.1.318");
    }

    #[test]
    fn ext_2_only_the_vendors_signed_file_with_its_checksum_is_installed() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let signed = || Ok(EXPECTED_SIGNER.to_owned());
        let (path, expected) = fake(&dirs, b"claude binary");
        let mut wrong_size = expected.clone();
        wrong_size.size += 1;
        assert!(finish_install(&dirs, &catalog(&[]), &wrong_size, &path, signed(), NOW).is_err());
        let mut wrong_sha = expected.clone();
        wrong_sha.sha256 = "b".repeat(64);
        assert!(finish_install(&dirs, &catalog(&[]), &wrong_sha, &path, signed(), NOW).is_err());
        let other = finish_install(
            &dirs,
            &catalog(&[]),
            &expected,
            &path,
            Ok("Someone Else".to_owned()),
            NOW,
        );
        assert!(other.unwrap_err().message.contains("Someone Else"));
        assert!(
            finish_install(
                &dirs,
                &catalog(&[]),
                &expected,
                &path,
                Err("not signed".to_owned()),
                NOW
            )
            .is_err()
        );
        assert!(
            finish_install(
                &dirs,
                &catalog(&["2.1.89"]),
                &expected,
                &path,
                signed(),
                NOW
            )
            .is_err()
        );
        assert!(
            finish_install(
                &dirs,
                &CatalogView {
                    providers: Vec::new(),
                    ..catalog(&[])
                },
                &expected,
                &path,
                signed(),
                NOW
            )
            .is_err()
        );
        assert!(path.is_file(), "a refused download is left for the caller");
        assert!(installed(&dirs).providers.is_empty());
        let done = finish_install(&dirs, &catalog(&[]), &expected, &path, signed(), NOW).unwrap();
        assert_eq!(done.version, "2.1.89");
        let target = binary(&dirs, PROVIDER, "2.1.89");
        assert_eq!(std::fs::read(&target).unwrap(), b"claude binary");
        let view = installed(&dirs);
        assert_eq!(view.providers.len(), 1);
        assert_eq!(view.providers[0].state.active.as_deref(), Some("2.1.89"));
        assert!(view.providers[0].missing.is_empty());
        let (again, _) = fake(&dirs, b"claude binary");
        finish_install(&dirs, &catalog(&[]), &expected, &again, signed(), NOW).unwrap();
        assert_eq!(installed(&dirs).providers[0].state.versions.len(), 1);
        std::fs::write(&target, b"changed on disk").unwrap();
        let (third, _) = fake(&dirs, b"claude binary");
        assert!(finish_install(&dirs, &catalog(&[]), &expected, &third, signed(), NOW).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"changed on disk");
    }

    #[test]
    fn ext_2_removing_moves_aside_and_a_broken_record_is_kept() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let (path, expected) = fake(&dirs, b"claude binary");
        finish_install(
            &dirs,
            &catalog(&[]),
            &expected,
            &path,
            Ok(EXPECTED_SIGNER.to_owned()),
            NOW,
        )
        .unwrap();
        let plan = remove_plan(&dirs, PROVIDER, NOW).unwrap();
        assert_eq!(plan.versions, ["2.1.89"]);
        assert!(remove(&dirs, PROVIDER, "not the plan", NOW).is_err());
        let moved = remove(&dirs, PROVIDER, &plan.plan_id, NOW).unwrap();
        assert!(
            Path::new(&moved)
                .join("2.1.89")
                .join("claude.exe")
                .is_file()
        );
        assert!(installed(&dirs).providers.is_empty());
        assert!(remove_plan(&dirs, PROVIDER, NOW).is_err());
        std::fs::write(registry_path(&dirs), b"{broken").unwrap();
        assert_eq!(installed(&dirs).warnings.len(), 1);
        let (path, expected) = fake(&dirs, b"claude binary");
        finish_install(
            &dirs,
            &catalog(&[]),
            &expected,
            &path,
            Ok(EXPECTED_SIGNER.to_owned()),
            NOW,
        )
        .unwrap();
        let kept = registry_path(&dirs).with_file_name(format!("installed.json.broken-{NOW}"));
        assert_eq!(std::fs::read(kept).unwrap(), b"{broken");
        assert_eq!(installed(&dirs).providers.len(), 1);
    }

    fn manifest_for(version: &str, bytes: &[u8]) -> String {
        format!(
            r#"{{"version":"{version}","platforms":{{"{p}":{{"binary":"claude.exe","checksum":"{sha}","size":{size}}}}}}}"#,
            p = platform(),
            sha = crate::digest::sha256_hex(bytes),
            size = bytes.len()
        )
    }

    #[test]
    fn arc_1_install_plan_and_install_run_in_core_with_fake_network_callbacks() {
        let s = crate::ops::tests::setup();
        let env = &s.env;
        let host = "downloads.claude.ai";
        let body = b"fake claude binary".to_vec();
        let manifest = manifest_for("2.1.89", &body);
        let answer = |h: &str, path: &str, max: usize| {
            assert_eq!(h, host);
            if path == latest_path() {
                assert_eq!(max, MAX_VERSION_BYTES);
                Ok(b"2.1.89\n".to_vec())
            } else if path == manifest_path("2.1.89") {
                assert_eq!(max, MAX_MANIFEST_BYTES);
                Ok(manifest.clone().into_bytes())
            } else {
                Err(FetchFailure::Status(404))
            }
        };
        let (planned, expected) = plan_with(env, PROVIDER, &catalog(&[]), host, answer).unwrap();
        assert_eq!(
            (planned.version.as_str(), planned.size),
            ("2.1.89", body.len() as u64)
        );
        assert_eq!(crate::fetch::audit_count(env, "ai-install-plan", "ok"), 1);
        let blocked = plan_with(env, PROVIDER, &catalog(&["2.1.89"]), host, answer).unwrap_err();
        assert_eq!(blocked.kind, ErrorKind::Refused);
        let missing = plan_with(env, PROVIDER, &catalog(&[]), host, |_, _, _| {
            Err(FetchFailure::Status(404))
        })
        .unwrap_err();
        assert_eq!(
            missing.message,
            "the file was not found on the maker's download site (downloads.claude.ai answered 404)"
        );
        assert_eq!(
            crate::fetch::audit_count(env, "ai-install-plan", "failed"),
            2
        );
        assert_eq!(
            super::plan(env, "other", answer).unwrap_err().kind,
            ErrorKind::Input
        );
        assert_eq!(
            super::plan(env, PROVIDER, answer).unwrap_err().message,
            "claude-code is not in the list of checked AI extensions"
        );

        let down = install_with(
            env,
            &catalog(&[]),
            host,
            &expected,
            |_, _, _, _, _| Err(FetchFailure::Status(503)),
            |_| Ok(EXPECTED_SIGNER.to_owned()),
        )
        .unwrap_err();
        assert_eq!(down.kind, ErrorKind::Storage);
        assert_eq!(
            down.message,
            "the download from downloads.claude.ai did not finish: the server answered 503"
        );
        let wrong = install_with(
            env,
            &catalog(&[]),
            host,
            &expected,
            |_, _, _, _, dest| {
                std::fs::write(dest, b"something else entirely").unwrap();
                Ok(())
            },
            |_| Ok(EXPECTED_SIGNER.to_owned()),
        )
        .unwrap_err();
        assert_eq!(wrong.kind, ErrorKind::Refused);
        let leftovers = std::fs::read_dir(download_dir(&env.dirs).unwrap())
            .unwrap()
            .count();
        assert_eq!(leftovers, 0, "a failed download is not left behind");
        let done = install_with(
            env,
            &catalog(&[]),
            host,
            &expected,
            |h, path, max, limit, dest| {
                assert_eq!((h, path), (host, binary_path("2.1.89").as_str()));
                assert_eq!((max, limit), (MAX_BINARY_BYTES, DOWNLOAD_TIME_LIMIT));
                std::fs::write(dest, &body).unwrap();
                Ok(())
            },
            |_| Ok(EXPECTED_SIGNER.to_owned()),
        )
        .unwrap();
        assert_eq!(done.version, "2.1.89");
        assert_eq!(crate::fetch::audit_count(env, "ai-install", "started"), 3);
        assert_eq!(crate::fetch::audit_count(env, "ai-install", "failed"), 2);
        assert_eq!(crate::fetch::audit_count(env, "ai-install", "ok"), 1);

        let signed = |_: &Path| Ok(EXPECTED_SIGNER.to_owned());
        let (version, exe) =
            active_checked(&env.dirs, PROVIDER, "missing", || Ok(catalog(&[])), signed).unwrap();
        assert_eq!(
            (version.as_str(), exe),
            ("2.1.89", binary(&env.dirs, PROVIDER, "2.1.89"))
        );
        assert!(
            active_checked(
                &env.dirs,
                PROVIDER,
                "missing",
                || Ok(catalog(&["2.1.89"])),
                signed
            )
            .is_err()
        );
        assert_eq!(
            active_checked(&env.dirs, "other", "missing", || Ok(catalog(&[])), signed)
                .unwrap_err()
                .kind,
            ErrorKind::Input
        );
        let home = tempfile::tempdir().unwrap();
        let empty = AppDirs::under(home.path());
        let none = active_checked_binary(&empty, PROVIDER).unwrap_err();
        assert_eq!(
            (none.kind, none.message.as_str()),
            (
                ErrorKind::NotFound,
                "Claude Code is not installed in ArkadianGuard"
            )
        );
    }

    #[test]
    fn arc_1_claude_sign_in_commands_are_planned_and_read_in_core() {
        let home = tempfile::tempdir().unwrap();
        let dirs = AppDirs::under(home.path());
        let exe = Path::new("C:\\x\\claude.exe");
        let status = auth_plan(&dirs, exe, &["status", "--json"]);
        assert_eq!(status.program, exe);
        assert_eq!(
            status.args,
            ["auth", "status", "--json"].map(OsString::from)
        );
        assert_eq!(status.cwd, dirs.state);
        assert_eq!(
            status.env_remove,
            crate::agent_adapter::REMOVED_ENV
                .iter()
                .map(OsString::from)
                .collect::<Vec<_>>()
        );
        assert!(status.env.is_empty());
        assert_eq!(status.stdin, StdinPlan::Null);
        let login = sign_in_plan(&dirs, exe);
        assert_eq!(login.args, ["auth", "login"].map(OsString::from));
        assert_eq!(login.stdin, StdinPlan::Inherit);
        let out = |success: bool, stderr: &[u8]| ProcessOutcome {
            success,
            stdout: b"{}".to_vec(),
            stderr: stderr.to_vec(),
        };
        assert_eq!(auth_result(Ok(out(true, b""))).unwrap(), b"{}");
        let refused = auth_result(Ok(out(false, b" one\ntwo\nthree\nfour\n"))).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::Refused);
        assert_eq!(refused.message, "Claude Code: one · two · three");
        let lost = auth_result(Err(std::io::Error::other("gone"))).unwrap_err();
        assert_eq!(
            (lost.kind, lost.message.as_str()),
            (ErrorKind::Storage, "Claude Code did not finish (gone)")
        );
        assert!(ensure_enabled(&dirs, PROVIDER).is_ok());
        set_disabled(&dirs, PROVIDER, true).unwrap();
        let off = ensure_enabled(&dirs, PROVIDER).unwrap_err();
        assert_eq!(off.kind, ErrorKind::Refused);
        assert_eq!(known(PROVIDER).unwrap(), PROVIDER);
        assert_eq!(known("x").unwrap_err().message, "unknown AI extension");
    }
}
