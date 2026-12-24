//! The setup wizard: the window in which a person sets their first PIN and then, if they want, records
//! a finger and their face (UX8; ADR-0028, amendment of 2026-12-24; #745).
//!
//! In plain words: Linux Hello does nothing for a person without a PIN. This program asks for one, and
//! explains the rest. It opens one window, whose QML file is installed with it. The window talks to
//! the Agent through the Agent Link plugin, and the program starts no other program (ADR-0026).
//!
//! With `--first-run`, which only the login of a Plasma session uses, it opens only for a person who
//! has no PIN, and only once: after the window was closed a file in the person's state directory says
//! so (`the_wizard_is_offered_once`). Without the option it always opens.
//!
//! A PIN is typed into the window, so before anything else the program marks itself not dumpable, which
//! keeps other programs of the person from reading its memory.
//!
//! C4 container: `plasma` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)),
//! component `wizard`.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QString, QUrl};

/// The window's file.
const QML: &str = "file:///usr/share/linuxhello/setup/Main.qml";

/// The window's file for a first run.
const FIRST_RUN_QML: &str = "file:///usr/share/linuxhello/setup/FirstRun.qml";

/// The directory of Linux Hello's QML modules, besides Qt's own.
const IMPORT: &str = "/usr/lib/linuxhello/qml";

/// How the window ends when a first run had nothing to offer and showed nothing (`Main.qml`).
const NOT_SHOWN: i32 = 3;

/// The file that says the wizard was offered, in the directory for a program's state: `state` is
/// `XDG_STATE_HOME`, `home` is `HOME`. `None` when neither is an absolute path.
fn offered_file(state: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let absolute = |dir: Option<OsString>| dir.map(PathBuf::from).filter(|dir| dir.is_absolute());
    absolute(state)
        .or_else(|| absolute(home).map(|home| home.join(".local/state")))
        .map(|dir| dir.join("linuxhello/setup-offered"))
}

/// Remembers that the wizard was offered.
///
/// # Errors
///
/// The error of the file system. The wizard is then offered again at the next login.
fn remember(file: &Path) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(file, "The setup wizard of Linux Hello was shown once.\n")
}

/// Whether the arguments ask for a first run.
///
/// # Errors
///
/// The first argument the program does not know.
fn first_run(args: &[String]) -> Result<bool, String> {
    match args {
        [] => Ok(false),
        [only] if only == "--first-run" => Ok(true),
        [.., other] => Err(format!("unknown argument {other}; it knows --first-run")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = match first_run(&args) {
        Ok(first) => first,
        Err(reason) => {
            eprintln!("linuxhello-setup: {reason}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        eprintln!("linuxhello-setup: cannot mark the process not dumpable: {error}");
        return ExitCode::FAILURE;
    }
    let offered = offered_file(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"));
    // Without a place to remember it, a first run would come back at every login: then never.
    if first && !offered.as_deref().is_some_and(|file| !file.exists()) {
        return ExitCode::SUCCESS;
    }
    let mut app = QGuiApplication::new();
    let mut engine = QQmlApplicationEngine::new();
    let (Some(app), Some(mut engine)) = (app.as_mut(), engine.as_mut()) else {
        eprintln!("linuxhello-setup: Qt did not start");
        return ExitCode::FAILURE;
    };
    engine.as_mut().add_import_path(&QString::from(IMPORT));
    engine
        .as_mut()
        .on_object_creation_failed(|_, url| {
            eprintln!("linuxhello-setup: {url} did not load");
            std::process::exit(1);
        })
        .release();
    engine.load(&QUrl::from(if first { FIRST_RUN_QML } else { QML }));
    match app.exec() {
        0 => {}
        NOT_SHOWN => return ExitCode::SUCCESS,
        _ => return ExitCode::FAILURE,
    }
    if let (true, Some(file)) = (first, offered) {
        if let Err(error) = remember(&file) {
            eprintln!("linuxhello-setup: {}: {error}", file.display());
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{first_run, offered_file, remember};
    use std::path::Path;

    #[test]
    fn the_wizard_is_offered_once() {
        let dir = std::env::temp_dir().join(format!("lh-setup-{}", std::process::id()));
        let file = offered_file(Some(dir.clone().into()), None).unwrap();
        assert!(!file.exists());
        remember(&file).unwrap();
        assert!(file.exists());
        remember(&file).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_file_is_in_the_persons_state_directory() {
        let at = |state: Option<&str>, home: Option<&str>| {
            offered_file(state.map(Into::into), home.map(Into::into))
        };
        let below_home = Path::new("/home/a/.local/state/linuxhello/setup-offered");
        assert_eq!(at(None, Some("/home/a")).as_deref(), Some(below_home));
        assert_eq!(
            at(Some("rel"), Some("/home/a")).as_deref(),
            Some(below_home)
        );
        assert_eq!(
            at(Some("/s"), Some("/home/a")).as_deref(),
            Some(Path::new("/s/linuxhello/setup-offered"))
        );
        assert_eq!(at(None, None), None);
        assert_eq!(at(Some(""), Some("")), None);
    }

    #[test]
    fn only_the_first_run_argument_is_known() {
        let args = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(first_run(&args(&[])), Ok(false));
        assert_eq!(first_run(&args(&["--first-run"])), Ok(true));
        assert!(first_run(&args(&["--qml"])).is_err());
        assert!(first_run(&args(&["--first-run", "x"])).is_err());
    }
}
