//! linuxhello-face-helper: one request of the Agent, started by systemd for each connection. Without
//! an argument it serves `/run/linuxhello-face/face.sock` (`linuxhello-face.socket`,
//! `linuxhello-face@.service`) in the role `check`; with the argument `enrol` it serves
//! `/run/linuxhello-face/enrol.sock` (`linuxhello-face-enrol.socket`,
//! `linuxhello-face-enrol@.service`) in the role `enrol`. The connection is its standard input and
//! output; see the library for the exchange and what it refuses.
//!
//! Like the Agent and the TPM provider, it marks itself not dumpable and refuses to run unless the
//! AppArmor profile of its role enforces it (AGENTS.md invariant 3), before it reads anything:
//! `linuxhello-face-helper` for `check`, `linuxhello-face-enrol` for `enrol`, which alone may write
//! Howdy's face models.
//!
//! C4 container: `faceHelper` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use linuxhello_face_helper::{serve, Howdy, Outcome, Role};

/// The role the unit asks for: its only argument, `enrol`, or none for `check`. Anything else is
/// refused, so a mistyped unit does not serve a role by accident.
fn role_of(arguments: &[String]) -> Option<Role> {
    match arguments {
        [] => Some(Role::Check),
        [word] if word == "enrol" => Some(Role::Enrol),
        _ => None,
    }
}

/// The AppArmor profile the helper must run under in `role`.
const fn profile_of(role: Role) -> &'static str {
    match role {
        Role::Check => "linuxhello-face-helper",
        Role::Enrol => "linuxhello-face-enrol",
    }
}

/// Where the kernel gives a process its AppArmor label: the AppArmor file first, which is right
/// when several security modules are stacked, then the older shared one.
const LABEL_FILES: [&str; 2] = [
    "/proc/self/attr/apparmor/current",
    "/proc/self/attr/current",
];

/// Whether `label`, the text of a label file, says that `profile` enforces this process:
/// `<profile> (enforce)`, or a stack of it with `unconfined`. A complain-mode or mixed label,
/// another profile (the other role's included) and `unconfined` alone do not count
/// (`only_the_roles_profile_in_enforce_mode_counts`).
fn enforced(label: &str, profile: &str) -> bool {
    let Some(stack) = label
        .trim_end_matches(['\n', '\0'])
        .strip_suffix(" (enforce)")
    else {
        return false;
    };
    let parts: Vec<&str> = stack.split("//&").collect();
    parts.contains(&profile) && parts.iter().all(|p| *p == profile || *p == "unconfined")
}

/// Makes the process not dumpable and refuses to run unless `profile` enforces it.
///
/// # Errors
///
/// The reason the helper must not run, for the journal.
fn guard(profile: &str) -> Result<(), String> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("cannot mark the process not dumpable: {e}"))?;
    let label = LABEL_FILES.iter().find_map(|path| {
        std::fs::read_to_string(path)
            .ok()
            .filter(|label| !label.trim().is_empty())
    });
    match label {
        Some(label) if enforced(&label, profile) => Ok(()),
        label => Err(format!(
            "refusing to run: the AppArmor profile {profile} does not enforce this process (its label is {:?})",
            label.as_deref().map_or("unknown", |l| l.trim_end_matches(['\n', '\0']))
        )),
    }
}

/// The connection systemd passed as standard input.
///
/// # Errors
///
/// When standard input cannot be taken over.
fn connection() -> Result<UnixStream, String> {
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("standard input: {e}"))?;
    Ok(UnixStream::from(fd))
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some(role) = role_of(&arguments) else {
        eprintln!("linuxhello-face-helper: refusing to run: unknown arguments {arguments:?}");
        return ExitCode::FAILURE;
    };
    let mut stream = match guard(profile_of(role)).and_then(|()| connection()) {
        Ok(stream) => stream,
        Err(reason) => {
            eprintln!("linuxhello-face-helper: {reason}");
            return ExitCode::FAILURE;
        }
    };
    match serve(&mut stream, &Howdy::installed(), role) {
        Outcome::Answered(code) => {
            eprintln!("linuxhello-face-helper: answered {code}");
            ExitCode::SUCCESS
        }
        Outcome::Refused => {
            eprintln!("linuxhello-face-helper: refused: no request of this role came");
            ExitCode::FAILURE
        }
        Outcome::AgentLeft => {
            eprintln!("linuxhello-face-helper: the Agent left; Howdy was ended");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{enforced, profile_of, role_of, Role};

    #[test]
    fn only_the_roles_profile_in_enforce_mode_counts() {
        let check = profile_of(Role::Check);
        let enrol = profile_of(Role::Enrol);
        assert_eq!(check, "linuxhello-face-helper");
        assert_eq!(enrol, "linuxhello-face-enrol");
        assert!(enforced("linuxhello-face-helper (enforce)\n", check));
        assert!(enforced(
            "linuxhello-face-helper//&unconfined (enforce)\n",
            check
        ));
        assert!(enforced("linuxhello-face-enrol (enforce)\n", enrol));
        for label in [
            "",
            "unconfined",
            "linuxhello-face-helper (complain)\n",
            "linuxhello-agent (enforce)\n",
            "linuxhello-face-enrol (enforce)\n",
            "linuxhello-face-helper//child (enforce)\n",
            "linuxhello-face-helper//&other (enforce)\n",
            "linuxhello-face-helper//&unconfined (mixed)\n",
        ] {
            assert!(!enforced(label, check), "{label:?}");
        }
        assert!(!enforced("linuxhello-face-helper (enforce)\n", enrol));
    }

    #[test]
    fn the_unit_chooses_the_role_and_nothing_else_is_accepted() {
        assert_eq!(role_of(&[]), Some(Role::Check));
        assert_eq!(role_of(&["enrol".to_string()]), Some(Role::Enrol));
        for arguments in [
            vec!["check".to_string()],
            vec!["Enrol".to_string()],
            vec!["enrol".to_string(), "x".to_string()],
            vec![String::new()],
        ] {
            assert_eq!(role_of(&arguments), None, "{arguments:?}");
        }
    }
}
