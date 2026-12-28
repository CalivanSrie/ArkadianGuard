use arkguard_core::ops::setup::{
    self, NoWindow, Screen, Started, Surroundings, WINDOW_NAME, WindowStarter,
};
use arkguard_winsec::{OnlyOne, ReaderAnswer, ReaderPage};
use std::io::IsTerminal;

const ICON: &[u8] = include_bytes!("../../../extensions/vscode/media/icon.png");

pub struct Desktop {
    around: Surroundings,
    output_is_read: bool,
    held: Option<OnlyOne>,
}

impl Desktop {
    pub fn new(around: Surroundings, json: bool) -> Desktop {
        Desktop {
            around,
            output_is_read: json || std::io::stdout().is_terminal(),
            held: None,
        }
    }
}

impl Screen for Desktop {
    fn open(&mut self) -> Result<(), NoWindow> {
        setup::window_for_setup(self.around)?;
        match arkguard_winsec::claim_only_one(WINDOW_NAME) {
            Ok(Some(held)) => {
                self.held = Some(held);
                Ok(())
            }
            Ok(None) => Err(NoWindow::AlreadyOpen),
            Err(e) => Err(NoWindow::Failed(e.to_string())),
        }
    }

    fn ask(&mut self, page: &ReaderPage) -> Result<ReaderAnswer, String> {
        arkguard_winsec::show_reader(page, Some(ICON)).map_err(|e| e.to_string())
    }

    fn output_is_read(&self) -> bool {
        self.output_is_read
    }
}

pub struct OwnProgram;

impl WindowStarter for OwnProgram {
    fn is_open(&self) -> bool {
        arkguard_winsec::is_claimed(WINDOW_NAME)
    }

    fn start(&mut self, args: &[&str]) -> Result<Started, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot find this program's own file: {e}"))?;
        let started = arkguard_winsec::start_detached(&exe, args).map_err(|e| e.to_string())?;
        Ok(if started.on_its_own {
            Started::OnItsOwn
        } else {
            Started::TiedToTheHook
        })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use arkguard_core::appdirs::AppDirs;
    use arkguard_core::deps::CacheDirs;
    use arkguard_core::license;
    use arkguard_core::logs::Channel;
    use arkguard_core::ops::setup::StepState;
    use arkguard_core::ops::{self, Env, ErrorKind};
    use arkguard_winsec::hidden::{Isolated, press_in_window, serial};

    const TERMS: &str = "ArkadianGuard Terms of Use";
    const PROJECT: &str = "ArkadianGuard: set up this project";
    const READY: &str = "ArkadianGuard is ready";

    fn desktop() -> Desktop {
        Desktop {
            around: Surroundings {
                home_moved: false,
                window_off: false,
                ci: false,
                desktop: true,
            },
            output_is_read: false,
            held: None,
        }
    }

    fn env(home: &std::path::Path) -> Env {
        Env {
            dirs: AppDirs::under(home),
            channel: Channel::Cli,
            caches: CacheDirs::default(),
        }
    }

    fn press(isolated: &Isolated, clicks: &'static [(&str, &str)]) -> std::thread::JoinHandle<()> {
        let to = isolated.desktop();
        std::thread::spawn(move || {
            Isolated::join(to);
            for (title, button) in clicks {
                press_in_window(title, button);
            }
        })
    }

    #[test]
    fn rel_7_clicking_through_the_real_windows_accepts_and_sets_up() {
        let _serial = serial();
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let env = env(home.path());
        let isolated = Isolated::enter();
        let person = press(
            &isolated,
            &[
                (TERMS, "Accept"),
                (PROJECT, "Set up this project"),
                (READY, "Close"),
            ],
        );
        let mut screen = desktop();
        let done = setup::run(&env, Some(project.path()), "claude-code", &mut screen).unwrap();
        person.join().unwrap();
        assert_eq!(done.terms, StepState::DoneNow);
        assert_eq!(done.project.unwrap().state, StepState::DoneNow);
        assert!(license::status(&env.dirs).accepted());
        assert!(
            OwnProgram.is_open(),
            "the name is held while the program runs"
        );
        let mut second = desktop();
        assert_eq!(second.open(), Err(NoWindow::AlreadyOpen));
        drop(screen);
        assert!(!OwnProgram.is_open());
        assert!(second.open().is_ok());
    }

    #[test]
    fn rel_7_not_now_in_the_real_window_records_no_acceptance() {
        let _serial = serial();
        let home = tempfile::tempdir().unwrap();
        let env = env(home.path());
        let isolated = Isolated::enter();
        let person = press(&isolated, &[(TERMS, "Not now")]);
        let e = setup::run(&env, None, "claude-code", &mut desktop()).unwrap_err();
        person.join().unwrap();
        assert_eq!(e.kind, ErrorKind::Terms);
        assert_eq!(
            license::status(&env.dirs),
            license::LicenseStatus::NotAccepted
        );
        let left: Vec<_> = std::fs::read_dir(home.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(
            left,
            std::slice::from_ref(&env.dirs.state),
            "only the note of the no"
        );
        assert!(ops::require_license(&env).is_err());
    }
}
