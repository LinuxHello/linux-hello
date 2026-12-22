//! The passkey prompt: the window in which a person confirms that a website may use a passkey
//! (ADR-0034; #647, a part of #175).
//!
//! In plain words: a website asks for a passkey, and the Agent starts this program as the system
//! unit `linuxhello-prompt@<uid>.service`. It opens one window, whose QML file is installed with
//! it, and does nothing else. The window talks to the Agent through the Agent Link plugin and
//! decides nothing. The program starts no other program (ADR-0026).
//!
//! Another program of the same person must not get at the window's memory, where a PIN is while it
//! is typed. So before anything else the program marks itself not dumpable, which also keeps
//! `ptrace` out, and refuses to run unless its AppArmor profile confines it in enforce mode
//! (`the_prompt_runs_only_under_its_own_profile_in_enforce_mode`,
//! `the_prompt_refuses_to_run_unconfined`). It takes no argument: nobody can hand it another window
//! (`the_prompt_refuses_every_argument`).
//!
//! What the window shows is in `qml/` (#653). Its profile is `security/apparmor/linuxhello-prompt`
//! (#648). The Agent starts the program for each passkey request (#649).
//!
//! C4 container: `plasma` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)),
//! component `promptUi`.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QString, QUrl};

/// The AppArmor profile the program runs under.
const PROFILE: &str = "linuxhello-prompt";

/// The window's file.
const QML: &str = "file:///usr/share/linuxhello/prompt/Main.qml";

/// The directory of Linux Hello's QML modules.
const IMPORT: &str = "/usr/lib/linuxhello/qml";

/// Whether the process label `label` says that the prompt's profile enforces it.
fn enforced(label: &str) -> bool {
    linuxhello_dbus::confinement::enforced(label, PROFILE)
}

/// Before anything holds a secret: makes the process not dumpable, and refuses an argument and a
/// process that the prompt's profile does not enforce (AGENTS.md, invariant 3). `label` is the
/// label of this process, or `None` when it cannot be read.
///
/// # Errors
///
/// The reason the prompt must not run, for its standard error.
fn guard(arguments: usize, label: Option<&str>) -> Result<(), String> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("cannot mark the process not dumpable: {e}"))?;
    if arguments > 0 {
        return Err("it takes no argument".to_string());
    }
    if !label.is_some_and(enforced) {
        return Err(format!(
            "refusing to start: the AppArmor profile {PROFILE} does not enforce this process (its label is {:?})",
            label.map_or("unknown", |l| l.trim_end_matches(['\n', '\0']))
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let label = linuxhello_dbus::confinement::own_label();
    if let Err(reason) = guard(std::env::args_os().skip(1).count(), label.as_deref()) {
        eprintln!("linuxhello-prompt: {reason}");
        return ExitCode::FAILURE;
    }
    let mut app = QGuiApplication::new();
    let mut engine = QQmlApplicationEngine::new();
    let (Some(app), Some(mut engine)) = (app.as_mut(), engine.as_mut()) else {
        eprintln!("linuxhello-prompt: Qt did not start");
        return ExitCode::FAILURE;
    };
    engine.as_mut().add_import_path(&QString::from(IMPORT));
    engine
        .as_mut()
        .on_object_creation_failed(|_, url| {
            eprintln!("linuxhello-prompt: {url} did not load");
            std::process::exit(1);
        })
        .release();
    engine.load(&QUrl::from(QML));
    match app.exec() {
        0 => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::guard;

    const OWN: &str = "linuxhello-prompt (enforce)\n";

    #[test]
    fn the_prompt_runs_only_under_its_own_profile_in_enforce_mode() {
        assert_eq!(guard(0, Some(OWN)), Ok(()));
        for label in [
            None,
            Some(""),
            Some("unconfined"),
            Some("linuxhello-prompt (complain)\n"),
            Some("linuxhello-greeter (enforce)\n"),
            Some("linuxhello-prompt//child (enforce)\n"),
            Some("linuxhello-prompt//&other (enforce)\n"),
        ] {
            assert!(guard(0, label).is_err(), "{label:?}");
        }
    }

    #[test]
    fn the_prompt_refuses_every_argument() {
        assert!(guard(1, Some(OWN)).is_err());
    }

    #[test]
    fn the_prompt_is_not_dumpable_before_anything_is_checked() {
        assert!(guard(0, None).is_err());
        assert_eq!(
            rustix::process::dumpable_behavior(),
            Ok(rustix::process::DumpableBehavior::NotDumpable)
        );
    }
}
