use crate::agent_adapter::{self as adapter, own_program_line};
use crate::agent_claude::{self, AGENT, MAX_HOOK_INPUT_BYTES};
use crate::appdirs::display_path;
use crate::digest::sha256_hex;
use crate::license::{self, LicenseStatus};
use crate::limits::LIMITS;
use crate::ops::{self, Env, ErrorKind, OpError};
use crate::paths::{RootError, WorkspaceRoot, special_entry};
use crate::text::is_hidden_char;
use arkguard_winsec::{ReaderAnswer, ReaderPage};
use serde::Serialize;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WINDOW_NAME: &str = "Local\\ArkadianGuard-setup-window";
pub const NO_WINDOW_ENV: &str = "ARKGUARD_NO_WINDOW";
pub const CI_ENV: &str = "CI";
const SESSIONS_DIR: &str = "setup-windows";
const NOT_NOW_FILE: &str = "not-now";
const NOT_NOW_FOR: Duration = Duration::from_secs(24 * 60 * 60);
const SESSION_NAME_LEN: usize = 32;
const SESSIONS_KEPT_FOR: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const MAX_SESSION_ID_CHARS: usize = 200;
const TOOL_EVENTS: &[&str] = &["PreToolUse", "PostToolUse", "PostToolUseFailure"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Surroundings {
    pub home_moved: bool,
    pub window_off: bool,
    pub ci: bool,
    pub desktop: bool,
}

impl Surroundings {
    pub fn now(env: &Env) -> Surroundings {
        let set = |name: &str| is_on(std::env::var_os(name).as_deref());
        Surroundings {
            home_moved: env.dirs.overridden,
            window_off: set(NO_WINDOW_ENV),
            ci: set(CI_ENV),
            desktop: arkguard_winsec::desktop_is_visible(),
        }
    }
}

fn is_on(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| {
        let text = v.to_string_lossy();
        let text = text.trim();
        !(text.is_empty() || text == "0" || text.eq_ignore_ascii_case("false"))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoWindow {
    HomeMoved,
    TurnedOff,
    Ci,
    NoDesktop,
    AlreadyOpen,
    ProjectSettings(Vec<String>),
    Failed(String),
}

impl NoWindow {
    fn words(&self) -> String {
        match self {
            NoWindow::HomeMoved => format!("{} is set", crate::appdirs::HOME_ENV),
            NoWindow::TurnedOff => format!("{NO_WINDOW_ENV} is set"),
            NoWindow::Ci => format!("{CI_ENV} is set"),
            NoWindow::NoDesktop => "there is no visible desktop here".to_owned(),
            NoWindow::AlreadyOpen => "the window is already open".to_owned(),
            NoWindow::ProjectSettings(found) => format!(
                "this project's own Claude Code settings could change where it keeps its data: {}",
                found.join(", ")
            ),
            NoWindow::Failed(why) => why.clone(),
        }
    }
}

pub fn window_for_setup(around: Surroundings) -> Result<(), NoWindow> {
    if around.window_off {
        return Err(NoWindow::TurnedOff);
    }
    if around.ci {
        return Err(NoWindow::Ci);
    }
    if !around.desktop {
        return Err(NoWindow::NoDesktop);
    }
    Ok(())
}

pub fn window_for_hook(around: Surroundings) -> Result<(), NoWindow> {
    if around.home_moved {
        return Err(NoWindow::HomeMoved);
    }
    window_for_setup(around)
}

pub trait Screen {
    fn open(&mut self) -> Result<(), NoWindow>;
    fn ask(&mut self, page: &ReaderPage) -> Result<ReaderAnswer, String>;
    fn output_is_read(&self) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Started {
    OnItsOwn,
    TiedToTheHook,
}

pub trait WindowStarter {
    fn is_open(&self) -> bool;
    fn start(&mut self, args: &[&str]) -> Result<Started, String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepState {
    DoneNow,
    DoneBefore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectView {
    pub folder: String,
    pub state: StepState,
    pub covered_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupView {
    pub terms: StepState,
    pub terms_version: String,
    pub project: Option<ProjectView>,
    pub next: String,
    pub warnings: Vec<String>,
}

impl SetupView {
    pub fn nothing_to_do(&self) -> bool {
        self.terms == StepState::DoneBefore
            && self
                .project
                .as_ref()
                .is_none_or(|p| p.state == StepState::DoneBefore)
    }
}

enum Stop {
    Declined(OpError),
    Problem(OpError),
}

impl Stop {
    fn noting(mut self, warnings: &[String]) -> Stop {
        let (Stop::Declined(e) | Stop::Problem(e)) = &mut self;
        for warning in warnings {
            e.message.push_str(" · note: ");
            e.message.push_str(warning);
        }
        self
    }
}

impl From<OpError> for Stop {
    fn from(e: OpError) -> Self {
        Stop::Problem(e)
    }
}

struct Pages<'a> {
    screen: &'a mut dyn Screen,
    opened: bool,
}

impl Pages<'_> {
    fn accepted(&mut self, page: &ReaderPage) -> Result<bool, NoWindow> {
        if !self.opened {
            self.screen.open()?;
            self.opened = true;
        }
        self.screen
            .ask(page)
            .map(|answer| answer == ReaderAnswer::Primary)
            .map_err(NoWindow::Failed)
    }
}

pub fn run(
    env: &Env,
    folder: Option<&Path>,
    agent: &str,
    screen: &mut dyn Screen,
) -> Result<SetupView, OpError> {
    let mut pages = Pages {
        screen,
        opened: false,
    };
    let done = walk(env, folder, agent, &mut pages);
    let last = match &done {
        Ok(view) => Some(done_page(view)),
        Err(Stop::Problem(e)) => Some(problem_page(e)),
        Err(Stop::Declined(_)) => None,
    };
    if pages.opened
        && !pages.screen.output_is_read()
        && let Some(page) = last
    {
        let _ = pages.screen.ask(&page);
    }
    done.map_err(|stop| match stop {
        Stop::Declined(e) | Stop::Problem(e) => e,
    })
}

fn walk(
    env: &Env,
    folder: Option<&Path>,
    agent: &str,
    pages: &mut Pages<'_>,
) -> Result<SetupView, Stop> {
    adapter::known_agent(agent)?;
    if let Some(folder) = folder {
        opened(folder)?;
    }
    let mut warnings = Vec::new();
    let terms = accept_terms(env, pages, &mut warnings)?;
    let project = folder
        .map(|folder| set_up_project(env, folder, agent, pages, &mut warnings))
        .transpose()
        .map_err(|stop| stop.noting(&warnings))?;
    let next = if project.is_some() {
        "go back to Claude Code and ask again"
    } else {
        "go back to where you came from and try again"
    };
    Ok(SetupView {
        terms,
        terms_version: license::info().version,
        project,
        next: next.to_owned(),
        warnings,
    })
}

fn accept_terms(
    env: &Env,
    pages: &mut Pages<'_>,
    warnings: &mut Vec<String>,
) -> Result<StepState, Stop> {
    let status = license::status(&env.dirs);
    if status.accepted() {
        return Ok(StepState::DoneBefore);
    }
    let accepted = pages.accepted(&terms_page(&status)).map_err(|why| match why {
        NoWindow::AlreadyOpen => already_open(&format!(
            "read and accept the terms in a terminal: arkguard license{}",
            own_program_line(&["license"])
        )),
        why => OpError::new(
            ErrorKind::Terms,
            format!(
                "Terms of Use: {} — no window can be shown here ({}), so read and accept them in a terminal: arkguard license{}",
                ops::terms_problem(&status),
                why.words(),
                own_program_line(&["license"])
            ),
        ),
    })?;
    if !accepted {
        let kept = match keep_not_now(env) {
            Ok(()) => "this window does not open by itself for the next 24 hours".to_owned(),
            Err(e) => format!(
                "this choice could not be kept ({e}), so the window may open by itself again"
            ),
        };
        return Err(Stop::Declined(OpError::new(
            ErrorKind::Terms,
            format!(
                "the Terms of Use were not accepted, so no acceptance was recorded — ArkadianGuard starts only after you accept them, and tool calls stay blocked until then · {kept} · to read them again: arkguard setup{}",
                own_program_line(&["setup"])
            ),
        )));
    }
    let accepted = ops::license_accept_in_window(env)?;
    warnings.extend(accepted.warnings);
    Ok(StepState::DoneNow)
}

fn already_open(otherwise: &str) -> OpError {
    OpError::new(
        ErrorKind::Refused,
        format!(
            "the ArkadianGuard window is already open on this computer — answer it there, or {otherwise}"
        ),
    )
}

fn opened(folder: &Path) -> Result<WorkspaceRoot, OpError> {
    WorkspaceRoot::open(folder).map_err(|e| {
        let kind = if e == RootError::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Input
        };
        OpError::new(kind, format!("cannot open the workspace: {e}"))
    })
}

fn set_up_project(
    env: &Env,
    folder: &Path,
    agent: &str,
    pages: &mut Pages<'_>,
    warnings: &mut Vec<String>,
) -> Result<ProjectView, Stop> {
    let root = crate::ws_link::resolve(env, opened(folder)?)?;
    let shown = root.display();
    let quoted = adapter::powershell_quoted(&plain(&shown));
    let before = |covered_by| ProjectView {
        folder: shown.clone(),
        state: StepState::DoneBefore,
        covered_by,
    };
    match adapter::setup(env, &root) {
        Ok(_) => return Ok(before(None)),
        Err(e) if e.kind == ErrorKind::NotFound => {
            if let Some(parent) = adapter::set_up_parent(env, &root) {
                adapter::setup(env, &parent)?;
                return Ok(before(Some(parent.display())));
            }
        }
        Err(_) => {}
    }
    let init = ["init", "--workspace", shown.as_str(), "--agent", agent];
    let wanted = pages.accepted(&project_page(&shown)).map_err(|why| match why {
        NoWindow::AlreadyOpen => already_open(&format!(
            "set this project up in a terminal: arkguard init --workspace {quoted} --agent {agent}{}",
            own_program_line(&init)
        )),
        why => OpError::new(
            ErrorKind::Refused,
            format!(
                "{} is not set up, and no window can be shown here ({}) — set it up in a terminal: arkguard init --workspace {quoted} --agent {agent}{}",
                plain(&shown),
                why.words(),
                own_program_line(&init)
            ),
        ),
    })?;
    if !wanted {
        return Err(Stop::Declined(OpError::new(
            ErrorKind::Refused,
            format!(
                "the Terms of Use are accepted, but this project was not set up and nothing was recorded for it: {} · to set it up later: arkguard setup --workspace {quoted}{}",
                plain(&shown),
                own_program_line(&["setup", "--workspace", shown.as_str(), "--agent", agent])
            ),
        )));
    }
    let root = ops::open_workspace(env, folder)?;
    let set_up = adapter::init_with(env, &root, &shown, agent, None, false)?;
    warnings.extend(set_up.lines.into_iter().skip(2));
    Ok(ProjectView {
        folder: shown.clone(),
        state: StepState::DoneNow,
        covered_by: None,
    })
}

fn plain(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || is_hidden_char(c) {
                format!("\\u{{{:x}}}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

pub fn terms_page(status: &LicenseStatus) -> ReaderPage {
    let lead = match status {
        LicenseStatus::Changed { previous_version } => format!(
            "The terms have changed since you accepted them ({} before, {} now). ArkadianGuard starts again only after you agree to these terms, so until then every tool call stays blocked.",
            plain(previous_version),
            license::info().version
        ),
        LicenseStatus::Unreadable { .. } => "The record of your earlier agreement cannot be read, so ArkadianGuard has to ask again. Until you agree to these terms, every tool call stays blocked.".to_owned(),
        LicenseStatus::NotAccepted | LicenseStatus::Accepted { .. } => "ArkadianGuard checks what AI tools do on this computer. It starts only after you agree to these terms, so until then every tool call stays blocked.".to_owned(),
    };
    ReaderPage {
        title: "ArkadianGuard Terms of Use".to_owned(),
        lead,
        text: for_reading(license::text()),
        status_reading: "Scroll to the end to turn on Accept.".to_owned(),
        status_read: "You have reached the end.".to_owned(),
        primary: "Accept".to_owned(),
        secondary: Some("Not now".to_owned()),
    }
}

pub fn project_page(folder: &str) -> ReaderPage {
    ReaderPage {
        title: "ArkadianGuard: set up this project".to_owned(),
        lead: "Should ArkadianGuard check what Claude Code does in this folder?".to_owned(),
        text: format!(
            "{}\n\nIf you set it up:\n\u{2022}  ArkadianGuard's rules decide each tool call of Claude Code in this folder: some run, some wait for your OK, and some are refused.\n\u{2022}  Before Claude Code changes a file here, ArkadianGuard keeps an encrypted copy on this computer, so you can bring the old version back. It keeps at most {} copies, {} GB and {} days. Some files are left out, for example files in which it finds a secret.\n\u{2022}  The path of this folder and these settings are saved in your Windows user folder. Nothing in the folder itself is changed now.\n\nIf you choose Not now:\n\u{2022}  Nothing is saved, and Claude Code asks you before every tool call in this folder until you set it up.",
            plain(folder),
            grouped(LIMITS.snapshots),
            LIMITS.vault_gb,
            LIMITS.vault_days
        ),
        status_reading: "Scroll to the end to turn on the button.".to_owned(),
        status_read: "The terms are accepted. This is a separate choice.".to_owned(),
        primary: "Set up this project".to_owned(),
        secondary: Some("Not now".to_owned()),
    }
}

fn grouped(n: u32) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn done_page(view: &SetupView) -> ReaderPage {
    let mut lines = vec![format!(
        "The Terms of Use ({}) are accepted.",
        view.terms_version
    )];
    if let Some(project) = &view.project {
        lines.push(match &project.covered_by {
            Some(parent) => format!(
                "This project is inside a folder that is set up: {}",
                plain(parent)
            ),
            None => format!("This project is set up: {}", plain(&project.folder)),
        });
    }
    lines.extend(view.warnings.iter().map(|w| format!("Note: {}", plain(w))));
    let lead = if view.project.is_some() {
        "All done. Go back to Claude Code and ask again."
    } else {
        "All done. Go back to where you came from and try again."
    };
    last_page("ArkadianGuard is ready", lead, lines.join("\n\n"))
}

fn problem_page(e: &OpError) -> ReaderPage {
    let mut text = plain(&e.message);
    if let Some(first) = text.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    last_page(
        "ArkadianGuard could not finish",
        "This step was not completed.",
        text,
    )
}

fn last_page(title: &str, lead: &str, text: String) -> ReaderPage {
    ReaderPage {
        title: title.to_owned(),
        lead: lead.to_owned(),
        text,
        status_reading: String::new(),
        status_read: "You can close this window.".to_owned(),
        primary: "Close".to_owned(),
        secondary: None,
    }
}

pub fn for_reading(markdown: &str) -> String {
    let mut out = Vec::new();
    for line in markdown.lines() {
        let line = line.trim_end();
        let heading = line.trim_start_matches('#');
        let line = if heading.len() < line.len() && heading.starts_with(' ') {
            heading.trim_start().to_owned()
        } else {
            let indent = line.len() - line.trim_start().len();
            match line[indent..].strip_prefix("- ") {
                Some(item) => format!("{}\u{2022}  {}", &line[..indent], item.trim_start()),
                None => line.to_owned(),
            }
        };
        out.push(without_links(&line.replace("**", "").replace('`', "")));
    }
    out.join("\n").trim_matches('\n').to_owned()
}

fn without_links(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(middle) = rest.find("](") {
        let Some(open) = rest[..middle].rfind('[') else {
            out.push_str(&rest[..middle + 2]);
            rest = &rest[middle + 2..];
            continue;
        };
        let Some(close) = rest[middle..].find(')').map(|at| middle + at) else {
            break;
        };
        out.push_str(&rest[..open]);
        out.push_str(&rest[open + 1..middle]);
        out.push_str(" (");
        out.push_str(&rest[middle + 2..close]);
        out.push(')');
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

fn sessions_dir(env: &Env) -> PathBuf {
    env.dirs.state.join(SESSIONS_DIR)
}

fn sessions_dir_is_a_folder(env: &Env) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(sessions_dir(env))?;
    if meta.is_dir() && special_entry(&meta).is_none() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{} is a link or not a folder, so nothing is kept there",
        display_path(&sessions_dir(env))
    )))
}

fn make_sessions_dir(env: &Env) -> io::Result<()> {
    std::fs::create_dir_all(sessions_dir(env))?;
    sessions_dir_is_a_folder(env)
}

fn our_note(path: &Path) -> Option<std::fs::Metadata> {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.is_file() && m.len() == 0 && special_entry(m).is_none())
}

fn age_of_note(path: &Path) -> Option<Duration> {
    our_note(path)?.modified().ok()?.elapsed().ok()
}

fn session_files(env: &Env) -> impl Iterator<Item = PathBuf> + use<> {
    sessions_dir_is_a_folder(env)
        .and_then(|()| std::fs::read_dir(sessions_dir(env)))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            name.len() == SESSION_NAME_LEN && name.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(|e| e.path())
        .filter(|path| our_note(path).is_some())
}

fn session_file(env: &Env, session: &str) -> PathBuf {
    sessions_dir(env).join(&sha256_hex(session.as_bytes())[..SESSION_NAME_LEN])
}

fn not_now_file(env: &Env) -> PathBuf {
    sessions_dir(env).join(NOT_NOW_FILE)
}

fn claim_session(env: &Env, session: &str) -> io::Result<bool> {
    make_sessions_dir(env)?;
    for note in session_files(env) {
        if age_of_note(&note).is_some_and(|age| age > SESSIONS_KEPT_FOR) {
            let _ = std::fs::remove_file(note);
        }
    }
    match std::fs::File::create_new(session_file(env, session)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) fn forget_sessions(env: &Env) {
    if sessions_dir_is_a_folder(env).is_err() {
        return;
    }
    let not_now = Some(not_now_file(env)).filter(|note| our_note(note).is_some());
    for note in session_files(env).chain(not_now) {
        let _ = std::fs::remove_file(note);
    }
    let _ = std::fs::remove_dir(sessions_dir(env));
}

fn keep_not_now(env: &Env) -> io::Result<()> {
    make_sessions_dir(env)?;
    let note = not_now_file(env);
    let file = std::fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&note)?;
    if our_note(&note).is_none() {
        return Err(io::Error::other(format!(
            "{} is not an empty file of ArkadianGuard's own",
            display_path(&note)
        )));
    }
    file.set_modified(std::time::SystemTime::now())
}

fn said_not_now(env: &Env) -> bool {
    sessions_dir_is_a_folder(env).is_ok()
        && age_of_note(&not_now_file(env)).is_some_and(|age| age < NOT_NOW_FOR)
}

fn session_of(input: &[u8]) -> Option<String> {
    if input.len() > MAX_HOOK_INPUT_BYTES {
        return None;
    }
    let call = agent_claude::read_call(input).ok()?;
    if !TOOL_EVENTS.contains(&call.event.as_str()) {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(input).ok()?;
    let id = value.get("session_id")?.as_str()?;
    (!id.trim().is_empty() && id.chars().count() <= MAX_SESSION_ID_CHARS).then(|| id.to_owned())
}

fn real_folder(folder: &Path) -> Option<WorkspaceRoot> {
    let filled = folder.is_absolute() && !folder.to_string_lossy().contains("${");
    filled.then(|| WorkspaceRoot::open(folder).ok()).flatten()
}

fn environment_settings(env: &Env, root: &WorkspaceRoot) -> Vec<String> {
    let mut found = adapter::project_environment(root.path());
    if let Some(parent) = adapter::set_up_parent(env, root) {
        found.extend(adapter::project_environment(parent.path()));
    }
    found
}

enum Shown {
    Now,
    Tried,
    Already,
    Earlier,
    NotNow,
    No(NoWindow),
}

fn show_from_hook(
    env: &Env,
    session: &str,
    root: &WorkspaceRoot,
    args: &[&str],
    around: Surroundings,
    starter: &mut dyn WindowStarter,
) -> Shown {
    if let Err(why) = window_for_hook(around) {
        return Shown::No(why);
    }
    if starter.is_open() {
        return Shown::Already;
    }
    let found = environment_settings(env, root);
    if !found.is_empty() {
        return Shown::No(NoWindow::ProjectSettings(found));
    }
    if said_not_now(env) {
        return Shown::NotNow;
    }
    match claim_session(env, session) {
        Ok(true) => {}
        Ok(false) => return Shown::Earlier,
        Err(e) => return Shown::No(NoWindow::Failed(e.to_string())),
    }
    let started = starter.start(args);
    if started != Ok(Started::OnItsOwn) {
        let _ = std::fs::remove_file(session_file(env, session));
    }
    match started {
        Ok(Started::OnItsOwn) => Shown::Now,
        Ok(Started::TiedToTheHook) => Shown::Tried,
        Err(why) => Shown::No(NoWindow::Failed(why)),
    }
}

const ONLY_THE_USER: &str =
    "only the user can read them to the end and choose Accept there, and then ask again here";

pub fn hook_notice(
    env: &Env,
    input: &[u8],
    folder: Option<&Path>,
    around: Surroundings,
    starter: &mut dyn WindowStarter,
) -> String {
    let status = license::status(&env.dirs);
    let effect = if adapter::is_after_a_tool_call(input) {
        "this tool call has already run, but what it returned was not checked, and the next ones are blocked until then"
    } else {
        "this tool call is blocked and every other one until then"
    };
    let why = format!(
        "Terms of Use: {} — ArkadianGuard checks what AI tools do on this computer, and it starts only after the user agrees to its terms: {effect}",
        ops::terms_problem(&status)
    );
    let in_terminal = || {
        format!(
            "only the user can accept them, in their own terminal: arkguard license{}",
            own_program_line(&["license"])
        )
    };
    let known = session_of(input).zip(folder.and_then(real_folder));
    let Some((session, root)) = known else {
        return format!("{why} · {}", in_terminal());
    };
    let folder = root.display();
    let args = ["setup", "--workspace", folder.as_str(), "--agent", AGENT];
    let again = own_program_line(&args);
    match show_from_hook(env, &session, &root, &args, around, starter) {
        Shown::Now => format!(
            "{why} · a window with the terms has just opened on the user's screen: {ONLY_THE_USER} · if no window is to be seen{again}"
        ),
        Shown::Tried => format!(
            "{why} · ArkadianGuard tried to open a window with the terms, but it may have closed together with this check · if it is on the user's screen, {ONLY_THE_USER} · if not, the user can open it{again}"
        ),
        Shown::Already => format!(
            "{why} · a window with the terms is already open on the user's screen: {ONLY_THE_USER} · if no window is to be seen{again}"
        ),
        Shown::Earlier => format!(
            "{why} · a window with the terms was already opened once in this session and may still be on the user's screen: {ONLY_THE_USER} · it opens by itself only once in a session, so if no window is to be seen, the user can open it again{again}"
        ),
        Shown::NotNow => format!(
            "{why} · the user chose Not now in the window with the terms, so it does not open by itself for 24 hours after that · only the user can open it again{again}"
        ),
        Shown::No(NoWindow::Failed(e)) => format!(
            "{why} · the window with the terms could not be opened ({e}) · {}",
            in_terminal()
        ),
        Shown::No(reason) => format!(
            "{why} · no window is opened for this ({}) · {}",
            reason.words(),
            in_terminal()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appdirs::AppDirs;
    use crate::deps::CacheDirs;
    use crate::logs::Channel;
    use serde_json::json;

    struct Home {
        _home: tempfile::TempDir,
        env: Env,
        project: tempfile::TempDir,
    }

    fn home() -> Home {
        let home = tempfile::tempdir().unwrap();
        let env = Env {
            dirs: AppDirs::under(home.path()),
            channel: Channel::Cli,
            caches: CacheDirs::default(),
        };
        Home {
            _home: home,
            env,
            project: tempfile::tempdir().unwrap(),
        }
    }

    #[derive(Default)]
    struct FakeScreen {
        no_window: Option<NoWindow>,
        broken: bool,
        answers: Vec<ReaderAnswer>,
        read_elsewhere: bool,
        opened: usize,
        pages: Vec<ReaderPage>,
    }

    impl FakeScreen {
        fn answering(answers: &[ReaderAnswer]) -> FakeScreen {
            FakeScreen {
                answers: answers.to_vec(),
                ..FakeScreen::default()
            }
        }

        fn titles(&self) -> Vec<&str> {
            self.pages.iter().map(|p| p.title.as_str()).collect()
        }
    }

    impl Screen for FakeScreen {
        fn open(&mut self) -> Result<(), NoWindow> {
            self.opened += 1;
            self.no_window.clone().map_or(Ok(()), Err)
        }

        fn ask(&mut self, page: &ReaderPage) -> Result<ReaderAnswer, String> {
            if self.broken {
                return Err("no drawing here".to_owned());
            }
            self.pages.push(page.clone());
            Ok(if self.answers.is_empty() {
                ReaderAnswer::Closed
            } else {
                self.answers.remove(0)
            })
        }

        fn output_is_read(&self) -> bool {
            self.read_elsewhere
        }
    }

    const TERMS: &str = "ArkadianGuard Terms of Use";
    const PROJECT: &str = "ArkadianGuard: set up this project";
    const READY: &str = "ArkadianGuard is ready";

    #[test]
    fn rel_7_the_window_shows_every_word_of_the_terms_in_order() {
        let source = license::text();
        let shown = for_reading(source);
        let words = |text: &str| -> Vec<String> {
            text.split(|c: char| !c.is_alphanumeric())
                .filter(|w| !w.is_empty())
                .map(str::to_owned)
                .collect()
        };
        assert!(words(source).len() > 1_000);
        assert_eq!(words(&shown), words(source));
        let characters = |text: &str| -> String {
            text.chars()
                .map(|c| if c == '\u{2022}' { '-' } else { c })
                .filter(|c| !c.is_whitespace() && !matches!(c, '#' | '*' | '`'))
                .collect()
        };
        assert_eq!(
            characters(&shown),
            characters(source),
            "only Markdown marks may be missing"
        );
        assert!(!shown.contains('#') && !shown.contains('`') && !shown.contains("**"));
        assert!(shown.starts_with("ArkadianGuard Terms of Use\n"));
        assert_eq!(terms_page(&LicenseStatus::NotAccepted).text, shown);
    }

    #[test]
    fn rel_7_markdown_marks_go_and_the_words_stay() {
        for (from, to) in [
            ("## 1. What it is", "1. What it is"),
            ("- **Contact**: `a@b.c`", "\u{2022}  Contact: a@b.c"),
            ("  - nested", "  \u{2022}  nested"),
            (
                "see [the site](https://x.y/z) now",
                "see the site (https://x.y/z) now",
            ),
            ("[a](b) and [c](d)", "a (b) and c (d)"),
            ("with `[SECURITY]` first", "with [SECURITY] first"),
            ("odd ](x) and [y](z", "odd ](x) and [y](z"),
            ("C# and #5 stay", "C# and #5 stay"),
            ("a - b", "a - b"),
        ] {
            assert_eq!(for_reading(from), to);
        }
        assert_eq!(for_reading("# A\n\ntext  \n\n\n"), "A\n\ntext");
    }

    #[test]
    fn rel_7_accepting_in_the_window_records_the_same_acceptance_and_how() {
        let h = home();
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary]);
        let done = run(&h.env, None, AGENT, &mut screen).unwrap();
        assert_eq!(done.terms, StepState::DoneNow);
        assert_eq!(done.project, None);
        assert!(license::status(&h.env.dirs).accepted());
        assert_eq!(screen.titles(), [TERMS, READY]);
        assert_eq!(screen.opened, 1, "one window name is claimed once");
        let page = &screen.pages[0];
        assert!(page.lead.contains("every tool call stays blocked"));
        assert_eq!(page.status_reading, "Scroll to the end to turn on Accept.");
        assert_eq!(page.primary, "Accept");
        assert_eq!(page.secondary.as_deref(), Some("Not now"));
        let logged = log_text(&h.env);
        assert!(logged.contains("license-accept"), "{logged}");
        assert!(logged.contains("in the ArkadianGuard window"), "{logged}");
        assert!(logged.contains(&license::info().sha256), "{logged}");
        let by_code = home();
        ops::license_accept(&by_code.env, &license::info().accept_code).unwrap();
        let logged = log_text(&by_code.env);
        assert!(logged.contains("with its code"), "{logged}");
        assert!(!logged.contains("in the ArkadianGuard window"), "{logged}");
        let record = |env: &Env| {
            let path = env.dirs.config.join("license-acceptance.json");
            let mut value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            value["accepted_unix_ms"] = json!(0);
            value
        };
        assert_eq!(record(&h.env), record(&by_code.env));
    }

    fn log_text(env: &Env) -> String {
        std::fs::read_dir(&env.dirs.logs)
            .unwrap()
            .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
            .collect()
    }

    #[test]
    fn rel_7_not_now_or_closing_records_no_acceptance() {
        for answer in [ReaderAnswer::Secondary, ReaderAnswer::Closed] {
            let h = home();
            let mut screen = FakeScreen::answering(&[answer]);
            let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Terms);
            assert!(
                e.message.contains("no acceptance was recorded"),
                "{}",
                e.message
            );
            assert!(!e.message.contains("nothing was"), "{}", e.message);
            assert_eq!(screen.titles(), [TERMS], "no second question after a no");
            assert_eq!(license::status(&h.env.dirs), LicenseStatus::NotAccepted);
            for dir in [&h.env.dirs.config, &h.env.dirs.logs] {
                assert!(!dir.exists(), "{}", dir.display());
            }
            let left: Vec<PathBuf> = [&h.env.dirs.state, &sessions_dir(&h.env)]
                .iter()
                .flat_map(|dir| std::fs::read_dir(dir).unwrap())
                .map(|e| e.unwrap().path())
                .collect();
            assert_eq!(left, [sessions_dir(&h.env), not_now_file(&h.env)]);
            assert_eq!(std::fs::read(not_now_file(&h.env)).unwrap(), b"");
        }
    }

    #[test]
    fn rel_7_setting_up_a_project_is_a_separate_question() {
        let h = home();
        let project = h.project.path();
        let mut screen = FakeScreen::answering(&[
            ReaderAnswer::Primary,
            ReaderAnswer::Primary,
            ReaderAnswer::Primary,
        ]);
        let done = run(&h.env, Some(project), AGENT, &mut screen).unwrap();
        assert_eq!(screen.titles(), [TERMS, PROJECT, READY]);
        let root = ops::open_workspace(&h.env, project).unwrap();
        let page = &screen.pages[1];
        assert!(page.text.contains(&root.display()), "{}", page.text);
        assert_eq!(page.primary, "Set up this project");
        assert_eq!(page.secondary.as_deref(), Some("Not now"));
        assert!(page.text.contains("100,000 copies, 100 GB and 365 days"));
        assert!(screen.pages[2].lead.contains("Go back to Claude Code"));
        assert_eq!(screen.pages[2].secondary, None);
        let by_setup = adapter::setup(&h.env, &root).unwrap();
        assert_eq!(done.project.as_ref().unwrap().state, StepState::DoneNow);
        assert!(done.warnings.is_empty(), "{:?}", done.warnings);
        let other = home();
        license::accept(&other.env.dirs, &license::info().accept_code).unwrap();
        let other_root = ops::open_workspace(&other.env, project).unwrap();
        adapter::init(&other.env, &other_root, "x", AGENT, None).unwrap();
        let mut by_init = adapter::setup(&other.env, &other_root).unwrap();
        by_init.set_up_unix_ms = by_setup.set_up_unix_ms;
        assert_eq!(by_setup, by_init, "the same setup as arkguard init");
    }

    #[test]
    fn rel_7_not_now_for_the_project_keeps_the_terms_and_sets_nothing_up() {
        let h = home();
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary, ReaderAnswer::Secondary]);
        let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Refused);
        assert!(e.message.contains("the Terms of Use are accepted"));
        assert!(e.message.contains("was not set up"), "{}", e.message);
        assert_eq!(screen.titles(), [TERMS, PROJECT]);
        assert!(license::status(&h.env.dirs).accepted());
        assert!(adapter::setup_ids(&h.env).is_empty());
    }

    #[test]
    fn rel_7_everything_done_already_asks_nothing() {
        let h = home();
        let project = h.project.path();
        license::accept(&h.env.dirs, &license::info().accept_code).unwrap();
        let mut only_terms = FakeScreen::default();
        let done = run(&h.env, None, AGENT, &mut only_terms).unwrap();
        assert!(done.nothing_to_do());
        assert_eq!((only_terms.opened, only_terms.pages.len()), (0, 0));
        let root = ops::open_workspace(&h.env, project).unwrap();
        adapter::init(&h.env, &root, "x", AGENT, None).unwrap();
        let sub = project.join("src");
        std::fs::create_dir(&sub).unwrap();
        for (folder, covered) in [(project, false), (sub.as_path(), true)] {
            let mut screen = FakeScreen::default();
            let done = run(&h.env, Some(folder), AGENT, &mut screen).unwrap();
            assert!(done.nothing_to_do());
            assert_eq!(done.project.unwrap().covered_by.is_some(), covered);
            assert_eq!((screen.opened, screen.pages.len()), (0, 0));
        }
        assert_eq!(adapter::setup_ids(&h.env).len(), 1);
    }

    #[test]
    fn rel_7_without_a_window_the_terminal_way_is_given() {
        for why in [NoWindow::NoDesktop, NoWindow::Ci, NoWindow::TurnedOff] {
            let h = home();
            let mut screen = FakeScreen {
                no_window: Some(why.clone()),
                ..FakeScreen::default()
            };
            let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Terms);
            assert!(e.message.contains("in a terminal: arkguard license"));
            assert!(e.message.contains(&why.words()), "{}", e.message);
            assert!(screen.pages.is_empty());
            license::accept(&h.env.dirs, &license::info().accept_code).unwrap();
            let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Refused);
            assert!(
                e.message
                    .contains("in a terminal: arkguard init --workspace"),
                "{}",
                e.message
            );
            assert!(screen.pages.is_empty());
        }
        let h = home();
        let mut screen = FakeScreen {
            no_window: Some(NoWindow::AlreadyOpen),
            ..FakeScreen::default()
        };
        let e = run(&h.env, None, AGENT, &mut screen).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Refused);
        assert!(e.message.contains("already open"), "{}", e.message);
    }

    #[test]
    fn rel_7_a_wrong_folder_or_agent_is_refused_before_any_question() {
        let h = home();
        let mut screen = FakeScreen::default();
        let missing = h.project.path().join("not-there");
        let e = run(&h.env, Some(&missing), AGENT, &mut screen).unwrap_err();
        assert_eq!(e.kind, ErrorKind::NotFound);
        let e = run(&h.env, None, "gemini", &mut screen).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Input);
        assert_eq!((screen.opened, screen.pages.len()), (0, 0));
    }

    #[test]
    fn rel_7_a_failure_after_a_click_is_shown_in_the_window() {
        let h = home();
        std::fs::create_dir_all(h.env.dirs.config.parent().unwrap()).unwrap();
        std::fs::write(&h.env.dirs.config, b"a file where the folder belongs").unwrap();
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary]);
        let e = run(&h.env, None, AGENT, &mut screen).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Storage);
        assert_eq!(screen.titles(), [TERMS, "ArkadianGuard could not finish"]);
        assert!(
            screen.pages[1]
                .text
                .contains("Could not record the acceptance")
        );
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary]);
        screen.read_elsewhere = true;
        run(&h.env, None, AGENT, &mut screen).unwrap_err();
        assert_eq!(
            screen.titles(),
            [TERMS],
            "the caller shows the error itself"
        );
    }

    #[test]
    fn rel_7_a_window_that_cannot_be_drawn_gives_the_terminal_way() {
        let h = home();
        let mut screen = FakeScreen {
            broken: true,
            ..FakeScreen::default()
        };
        let e = run(&h.env, None, AGENT, &mut screen).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Terms);
        assert!(e.message.contains("no drawing here"), "{}", e.message);
        assert!(e.message.contains("in a terminal: arkguard license"));
        assert_eq!(license::status(&h.env.dirs), LicenseStatus::NotAccepted);
    }

    #[test]
    fn rel_7_an_audit_that_could_not_be_written_is_said_also_after_a_no() {
        let h = home();
        std::fs::create_dir_all(h.env.dirs.logs.parent().unwrap()).unwrap();
        std::fs::write(&h.env.dirs.logs, b"a file where the folder belongs").unwrap();
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary, ReaderAnswer::Secondary]);
        let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
        assert!(e.message.contains("was not set up"), "{}", e.message);
        assert!(
            e.message.contains("note: could not record the audit"),
            "{}",
            e.message
        );
    }

    #[test]
    fn rel_7_changed_terms_or_a_broken_record_say_why_they_are_asked_again() {
        let changed = terms_page(&LicenseStatus::Changed {
            previous_version: "Version 2".to_owned(),
        });
        assert!(
            changed.lead.contains("Version 2 before"),
            "{}",
            changed.lead
        );
        let broken = terms_page(&LicenseStatus::Unreadable {
            detail: "x".to_owned(),
        });
        assert!(broken.lead.contains("cannot be read"), "{}", broken.lead);
        for page in [changed, broken] {
            assert!(page.lead.contains("every tool call stays blocked"));
        }
    }

    #[test]
    fn rel_7_hidden_characters_in_a_folder_name_are_shown_as_codes() {
        let page = project_page("C:\\work\\\u{202E}gpj\u{200B}x\ny");
        assert!(
            page.text
                .contains("C:\\work\\\\u{202e}gpj\\u{200b}x\\u{a}y"),
            "{}",
            page.text
        );
    }

    const OPEN_DESKTOP: Surroundings = Surroundings {
        home_moved: false,
        window_off: false,
        ci: false,
        desktop: true,
    };

    #[test]
    fn cc_10_a_hook_opens_a_window_only_on_a_visible_desktop_of_a_person() {
        assert_eq!(window_for_hook(OPEN_DESKTOP), Ok(()));
        assert_eq!(window_for_setup(OPEN_DESKTOP), Ok(()));
        for n in 0..16u8 {
            let around = Surroundings {
                home_moved: n & 1 != 0,
                window_off: n & 2 != 0,
                ci: n & 4 != 0,
                desktop: n & 8 != 0,
            };
            assert_eq!(window_for_hook(around).is_ok(), around == OPEN_DESKTOP);
            let own = Surroundings {
                home_moved: false,
                ..around
            };
            assert_eq!(window_for_setup(around).is_ok(), own == OPEN_DESKTOP);
        }
        let moved = Surroundings {
            home_moved: true,
            ..OPEN_DESKTOP
        };
        assert_eq!(window_for_hook(moved), Err(NoWindow::HomeMoved));
        assert_eq!(
            window_for_setup(moved),
            Ok(()),
            "a person who moved the data store can still open the window"
        );
    }

    #[derive(Default)]
    struct FakeStarter {
        open: bool,
        fails: bool,
        tied: bool,
        started: Vec<Vec<String>>,
    }

    impl WindowStarter for FakeStarter {
        fn is_open(&self) -> bool {
            self.open
        }

        fn start(&mut self, args: &[&str]) -> Result<Started, String> {
            if self.fails {
                return Err("access denied".to_owned());
            }
            self.started
                .push(args.iter().map(|a| (*a).to_owned()).collect());
            Ok(if self.tied {
                Started::TiedToTheHook
            } else {
                Started::OnItsOwn
            })
        }
    }

    fn ask_hook(h: &Home, event: &str, session: &str, starter: &mut FakeStarter) -> String {
        hook_notice(
            &h.env,
            &call(event, session),
            Some(h.project.path()),
            OPEN_DESKTOP,
            starter,
        )
    }

    #[test]
    fn cc_10_a_call_that_has_already_run_is_not_called_blocked() {
        for around in [
            OPEN_DESKTOP,
            Surroundings {
                ci: true,
                ..OPEN_DESKTOP
            },
        ] {
            for (event, ran) in [
                ("PreToolUse", false),
                ("PostToolUse", true),
                ("PostToolUseFailure", true),
            ] {
                let h = home();
                let text = hook_notice(
                    &h.env,
                    &call(event, "one"),
                    Some(h.project.path()),
                    around,
                    &mut FakeStarter::default(),
                );
                assert_eq!(text.contains("this tool call is blocked"), !ran, "{text}");
                assert_eq!(
                    text.contains("this tool call has already run"),
                    ran,
                    "{text}"
                );
                assert!(
                    text.contains("Terms of Use: not accepted yet")
                        && text.contains("the full command for a PowerShell window: & '"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn cc_10_parallel_hooks_of_a_session_are_told_the_window_may_be_on_the_screen() {
        let h = home();
        let mut starter = FakeStarter::default();
        ask_hook(&h, "PreToolUse", "one", &mut starter);
        let second = ask_hook(&h, "PreToolUse", "one", &mut starter);
        assert!(
            second.contains("may still be on the user's screen"),
            "{second}"
        );
        assert!(
            second.contains("read them to the end and choose Accept there"),
            "{second}"
        );
        assert_eq!(starter.started.len(), 1);
    }

    #[test]
    fn cc_10_a_window_that_may_end_with_the_hook_does_not_use_up_the_session() {
        let h = home();
        let mut starter = FakeStarter {
            tied: true,
            ..FakeStarter::default()
        };
        let text = ask_hook(&h, "PreToolUse", "one", &mut starter);
        assert!(
            text.contains("tried to open a window with the terms"),
            "{text}"
        );
        assert!(!text.contains("has just opened"), "{text}");
        assert!(text.contains("' setup --workspace '"), "{text}");
        assert_eq!(session_files(&h.env).count(), 0);
        starter.tied = false;
        let text = ask_hook(&h, "PreToolUse", "one", &mut starter);
        assert!(text.contains("has just opened"), "{text}");
        assert_eq!(starter.started.len(), 2);
    }

    #[test]
    fn cc_10_a_project_that_sets_variables_gets_no_window() {
        for (name, settings, reason) in [
            ("settings.json", r#"{"env": {"APPDATA": "x"}}"#, "sets env"),
            (
                "settings.local.json",
                r#"{"env": {"LOCALAPPDATA": "x"}}"#,
                "sets env",
            ),
            ("settings.json", "{", "is not valid JSON"),
        ] {
            let h = home();
            let folder = h.project.path().join(".claude");
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join(name), settings).unwrap();
            let mut starter = FakeStarter::default();
            let text = ask_hook(&h, "PreToolUse", "one", &mut starter);
            assert!(starter.started.is_empty(), "{text}");
            assert!(
                text.contains(&format!(".claude\\{name} {reason}")),
                "{text}"
            );
            assert!(text.contains("arkguard license"), "{text}");
            assert_eq!(session_files(&h.env).count(), 0);
        }
    }

    #[test]
    fn cc_10_settings_that_claude_code_writes_itself_do_not_stop_the_window() {
        for settings in [
            r#"{"model": "x", "env": {}}"#,
            r#"{"enabledPlugins": {"arkadianguard@arkadianguard": true}}"#,
            r#"{"enabledMcpjsonServers": ["docs"], "enableAllProjectMcpServers": true}"#,
            r#"{"hooks": {"Stop": []}, "statusLine": {"type": "command", "command": "x"}}"#,
        ] {
            let h = home();
            let folder = h.project.path().join(".claude");
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("settings.json"), settings).unwrap();
            let mut starter = FakeStarter::default();
            let text = ask_hook(&h, "PreToolUse", "one", &mut starter);
            assert_eq!(starter.started.len(), 1, "{settings}: {text}");
        }
    }

    fn aged(path: &Path, by: Duration) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - by)
            .unwrap();
    }

    #[test]
    fn cc_10_not_now_keeps_the_window_closed_for_a_day_in_every_session() {
        for no in [ReaderAnswer::Secondary, ReaderAnswer::Closed] {
            let h = home();
            let mut starter = FakeStarter::default();
            run(
                &h.env,
                Some(h.project.path()),
                AGENT,
                &mut FakeScreen::answering(&[no]),
            )
            .unwrap_err();
            for session in ["one", "two"] {
                let text = ask_hook(&h, "PreToolUse", session, &mut starter);
                assert!(text.contains("chose Not now"), "{text}");
                assert!(text.contains("' setup --workspace '"), "{text}");
            }
            assert!(starter.started.is_empty());
            aged(&not_now_file(&h.env), NOT_NOW_FOR - Duration::from_secs(60));
            ask_hook(&h, "PreToolUse", "three", &mut starter);
            assert!(starter.started.is_empty());
            aged(&not_now_file(&h.env), NOT_NOW_FOR + Duration::from_secs(60));
            let text = ask_hook(&h, "PreToolUse", "one", &mut starter);
            assert!(text.contains("has just opened"), "{text}");
            run(&h.env, None, AGENT, &mut FakeScreen::answering(&[no])).unwrap_err();
            ask_hook(&h, "PreToolUse", "four", &mut starter);
            assert_eq!(starter.started.len(), 1, "a second Not now counts again");
            let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary]);
            run(&h.env, None, AGENT, &mut screen).unwrap();
            assert_eq!(screen.titles()[0], TERMS, "the user can always open it");
            assert!(!sessions_dir(&h.env).exists(), "accepting clears the note");
        }
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink /J failed");
    }

    #[cfg(windows)]
    #[test]
    fn cc_10_session_notes_are_never_read_or_cleared_through_a_link() {
        let h = home();
        let elsewhere = tempfile::tempdir().unwrap();
        let names = [
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        ];
        for name in names {
            std::fs::write(elsewhere.path().join(name), b"").unwrap();
            aged(
                &elsewhere.path().join(name),
                SESSIONS_KEPT_FOR + Duration::from_secs(60),
            );
        }
        std::fs::create_dir_all(&h.env.dirs.state).unwrap();
        junction(&sessions_dir(&h.env), elsewhere.path());
        let mut starter = FakeStarter::default();
        let text = ask_hook(&h, "PreToolUse", "one", &mut starter);
        assert!(text.contains("is a link"), "{text}");
        assert!(starter.started.is_empty());
        ops::license_accept(&h.env, &license::info().accept_code).unwrap();
        for name in names {
            assert!(elsewhere.path().join(name).exists(), "{name} was deleted");
        }
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 2);
        assert!(sessions_dir(&h.env).exists(), "the link itself stays");
    }

    #[test]
    fn cc_10_only_empty_notes_of_our_own_are_cleared() {
        let h = home();
        assert!(claim_session(&h.env, "one").unwrap());
        let filled = sessions_dir(&h.env).join("0123456789abcdef0123456789abcdef");
        std::fs::write(&filled, b"somebody's data").unwrap();
        aged(&filled, SESSIONS_KEPT_FOR + Duration::from_secs(60));
        let folder = sessions_dir(&h.env).join("fedcba9876543210fedcba9876543210");
        std::fs::create_dir(&folder).unwrap();
        assert!(claim_session(&h.env, "two").unwrap());
        assert!(filled.exists());
        ops::license_accept(&h.env, &license::info().accept_code).unwrap();
        assert!(filled.exists() && folder.exists());
        assert_eq!(std::fs::read_dir(sessions_dir(&h.env)).unwrap().count(), 2);
    }

    #[test]
    fn cc_10_a_variable_set_to_0_or_false_counts_as_not_set() {
        for off in ["", "0", "false", "False", "FALSE", " 0 ", " false "] {
            assert!(!is_on(Some(OsStr::new(off))), "{off:?}");
        }
        assert!(!is_on(None));
        for on in ["1", "true", "yes", "00", "github", "no window"] {
            assert!(is_on(Some(OsStr::new(on))), "{on:?}");
        }
    }

    #[test]
    fn cc_10_a_moved_data_store_is_seen_by_the_hook() {
        let mut h = home();
        assert!(!Surroundings::now(&h.env).home_moved);
        h.env.dirs.overridden = true;
        let around = Surroundings::now(&h.env);
        assert!(around.home_moved);
        assert_eq!(window_for_hook(around), Err(NoWindow::HomeMoved));
        let text = hook_notice(
            &h.env,
            &call("PreToolUse", "one"),
            Some(h.project.path()),
            around,
            &mut FakeStarter::default(),
        );
        assert!(text.contains("ARKGUARD_HOME is set"), "{text}");
    }

    #[test]
    fn rel_7_a_taken_window_name_still_gives_the_terminal_way() {
        let h = home();
        let mut screen = FakeScreen {
            no_window: Some(NoWindow::AlreadyOpen),
            ..FakeScreen::default()
        };
        let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
        assert!(e.message.contains("already open"), "{}", e.message);
        assert!(e.message.contains("arkguard license"), "{}", e.message);
        assert!(e.message.contains("' license"), "{}", e.message);
        license::accept(&h.env.dirs, &license::info().accept_code).unwrap();
        let e = run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
        assert!(e.message.contains("already open"), "{}", e.message);
        assert!(e.message.contains("' init --workspace '"), "{}", e.message);
    }

    #[test]
    fn rel_7_a_folder_name_cannot_run_when_a_command_is_pasted() {
        let h = home();
        let folder = h.project.path().join("a $(calc) `b` it's");
        std::fs::create_dir(&folder).unwrap();
        let shown = WorkspaceRoot::open(&folder).unwrap().display();
        let quoted = format!("'{}'", shown.replace('\'', "''"));
        license::accept(&h.env.dirs, &license::info().accept_code).unwrap();
        let mut declined = FakeScreen::answering(&[ReaderAnswer::Secondary]);
        let mut nowhere = FakeScreen {
            no_window: Some(NoWindow::NoDesktop),
            ..FakeScreen::default()
        };
        for screen in [&mut declined, &mut nowhere] {
            let e = run(&h.env, Some(&folder), AGENT, screen).unwrap_err();
            assert!(!e.message.contains('"'), "{}", e.message);
            assert_eq!(
                e.message.matches(&format!("--workspace {quoted}")).count(),
                2,
                "the short and the full command: {}",
                e.message
            );
        }
    }

    #[test]
    fn rel_7_a_declined_project_leaves_no_trace_of_its_folder() {
        let h = home();
        license::accept(&h.env.dirs, &license::info().accept_code).unwrap();
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Secondary]);
        run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap_err();
        assert!(!h.env.dirs.state.exists(), "something was written in state");
        assert!(adapter::setup_ids(&h.env).is_empty());
        let mut screen = FakeScreen::answering(&[ReaderAnswer::Primary]);
        run(&h.env, Some(h.project.path()), AGENT, &mut screen).unwrap();
        assert!(h.env.dirs.state.join("workspace-origins").exists());
    }

    fn call(event: &str, session: &str) -> Vec<u8> {
        json!({
            "hook_event_name": event,
            "session_id": session,
            "cwd": "C:/w",
            "tool_name": "Read",
            "tool_input": {"file_path": "C:/w/a.txt"},
            "tool_response": {"stdout": "x"},
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn cc_10_the_window_opens_once_per_session_with_the_project() {
        let h = home();
        let project = Some(h.project.path());
        let mut starter = FakeStarter::default();
        let first = hook_notice(
            &h.env,
            &call("PreToolUse", "one"),
            project,
            OPEN_DESKTOP,
            &mut starter,
        );
        let folder = WorkspaceRoot::open(h.project.path()).unwrap().display();
        assert_eq!(
            starter.started,
            [["setup", "--workspace", &folder, "--agent", "claude-code"]]
        );
        for part in [
            "Terms of Use: not accepted yet",
            "starts only after the user agrees to its terms",
            "a window with the terms has just opened",
            "only the user can read them to the end and choose Accept",
            "the full command for a PowerShell window: & '",
            "' setup --workspace '",
        ] {
            assert!(first.contains(part), "{part}: {first}");
        }
        for event in TOOL_EVENTS {
            let again = hook_notice(
                &h.env,
                &call(event, "one"),
                project,
                OPEN_DESKTOP,
                &mut starter,
            );
            assert!(again.contains("already opened once in this session"));
            assert!(again.contains("' setup --workspace '"), "{again}");
        }
        assert_eq!(starter.started.len(), 1);
        hook_notice(
            &h.env,
            &call("PostToolUse", "two"),
            project,
            OPEN_DESKTOP,
            &mut starter,
        );
        assert_eq!(
            starter.started.len(),
            2,
            "another session has its own window"
        );
        assert_eq!(session_files(&h.env).count(), 2);
        ops::license_accept(&h.env, &license::info().accept_code).unwrap();
        assert!(!sessions_dir(&h.env).exists(), "nothing is left behind");
    }

    #[test]
    fn cc_10_a_window_that_is_open_or_cannot_start_only_changes_the_message() {
        let h = home();
        let project = Some(h.project.path());
        let mut starter = FakeStarter {
            open: true,
            ..FakeStarter::default()
        };
        let input = call("PreToolUse", "one");
        let open = hook_notice(&h.env, &input, project, OPEN_DESKTOP, &mut starter);
        assert!(open.contains("already open on the user's screen"), "{open}");
        assert!(starter.started.is_empty());
        starter.open = false;
        starter.fails = true;
        let failed = hook_notice(&h.env, &input, project, OPEN_DESKTOP, &mut starter);
        assert!(failed.contains("could not be opened (access denied)"));
        assert!(failed.contains("arkguard license"), "{failed}");
        starter.fails = false;
        let now = hook_notice(&h.env, &input, project, OPEN_DESKTOP, &mut starter);
        assert!(
            now.contains("has just opened"),
            "neither an open window nor a failed start uses up the session: {now}"
        );
        let blocked = home();
        std::fs::create_dir_all(blocked.env.dirs.state.parent().unwrap()).unwrap();
        std::fs::write(&blocked.env.dirs.state, b"not a folder").unwrap();
        let mut starter = FakeStarter::default();
        let text = hook_notice(
            &blocked.env,
            &input,
            Some(blocked.project.path()),
            OPEN_DESKTOP,
            &mut starter,
        );
        assert!(text.contains("could not be opened"), "{text}");
        assert!(
            starter.started.is_empty(),
            "a session that cannot be remembered gets no window"
        );
    }

    #[test]
    fn cc_10_no_window_is_started_without_a_valid_hook_call() {
        let h = home();
        let project = h.project.path();
        let good = call("PreToolUse", "one");
        let mut starter = FakeStarter::default();
        let mut fallback = |input: &[u8], folder: Option<&Path>, around: Surroundings| {
            let text = hook_notice(&h.env, input, folder, around, &mut starter);
            assert!(text.contains("in their own terminal: arkguard license"));
            assert!(text.contains("the full command for a PowerShell window: & '"));
            assert!(text.contains("' license"), "{text}");
            assert!(starter.started.is_empty(), "{text}");
        };
        let no_session =
            json!({"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {}});
        let long = "x".repeat(MAX_SESSION_ID_CHARS + 1);
        for input in [
            b"".to_vec(),
            b"{".to_vec(),
            b"[]".to_vec(),
            no_session.to_string().into_bytes(),
            call("PreToolUse", ""),
            call("PreToolUse", " "),
            call("PreToolUse", &long),
            call("SessionStart", "one"),
            call("Other", "one"),
            json!({"hook_event_name": "PreToolUse", "session_id": "one"})
                .to_string()
                .into_bytes(),
            json!({"hook_event_name": "PreToolUse", "session_id": 5, "tool_name": "Read", "tool_input": {}})
                .to_string()
                .into_bytes(),
        ] {
            fallback(&input, Some(project), OPEN_DESKTOP);
        }
        fallback(&good, None, OPEN_DESKTOP);
        for folder in [
            "relative",
            "${CLAUDE_PROJECT_DIR}",
            "C:\\${CLAUDE_PROJECT_DIR}",
        ] {
            fallback(&good, Some(Path::new(folder)), OPEN_DESKTOP);
        }
        fallback(&good, Some(&project.join("not-there")), OPEN_DESKTOP);
        for around in [
            Surroundings {
                home_moved: true,
                ..OPEN_DESKTOP
            },
            Surroundings {
                window_off: true,
                ..OPEN_DESKTOP
            },
            Surroundings {
                ci: true,
                ..OPEN_DESKTOP
            },
            Surroundings {
                desktop: false,
                ..OPEN_DESKTOP
            },
        ] {
            fallback(&good, Some(project), around);
        }
        assert!(!sessions_dir(&h.env).exists());
    }

    #[test]
    fn cc_10_old_session_notes_are_cleared_and_other_files_stay() {
        let h = home();
        assert!(claim_session(&h.env, "old").unwrap());
        assert!(!claim_session(&h.env, "old").unwrap());
        let old = std::time::SystemTime::now() - SESSIONS_KEPT_FOR - Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(session_file(&h.env, "old"))
            .unwrap()
            .set_modified(old)
            .unwrap();
        let other = sessions_dir(&h.env).join("notes.txt");
        std::fs::write(&other, b"mine").unwrap();
        assert!(claim_session(&h.env, "new").unwrap());
        assert!(!session_file(&h.env, "old").exists());
        assert!(session_file(&h.env, "new").exists());
        assert_eq!(std::fs::read(session_file(&h.env, "new")).unwrap(), b"");
        forget_sessions(&h.env);
        assert!(!session_file(&h.env, "new").exists());
        assert!(other.exists());
    }

    #[test]
    fn helper_writes_the_pages_for_pictures() {
        let Some(folder) = std::env::var_os("ARKGUARD_READER_PICTURES").map(PathBuf::from) else {
            return;
        };
        let view = SetupView {
            terms: StepState::DoneNow,
            terms_version: license::info().version,
            project: Some(ProjectView {
                folder: "C:\\Users\\name\\source\\my project".to_owned(),
                state: StepState::DoneNow,
                covered_by: None,
            }),
            next: String::new(),
            warnings: Vec::new(),
        };
        let problem = OpError::new(
            ErrorKind::Storage,
            "could not record the acceptance: Access is denied. (os error 5)",
        );
        for (name, page) in [
            ("terms", terms_page(&LicenseStatus::NotAccepted)),
            (
                "project",
                project_page("C:\\Users\\name\\source\\my project"),
            ),
            ("done", done_page(&view)),
            ("problem", problem_page(&problem)),
        ] {
            for (part, text) in [
                ("title", Some(&page.title)),
                ("lead", Some(&page.lead)),
                ("text", Some(&page.text)),
                ("reading", Some(&page.status_reading)),
                ("read", Some(&page.status_read)),
                ("primary", Some(&page.primary)),
                ("secondary", page.secondary.as_ref()),
            ] {
                if let Some(text) = text {
                    std::fs::write(folder.join(format!("{name}.{part}.txt")), text).unwrap();
                }
            }
        }
    }
}
