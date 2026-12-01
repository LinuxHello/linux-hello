//! linuxhello-face-helper: one face check for the Agent, started by systemd for each connection to
//! `/run/linuxhello-face/face.sock` (`linuxhello-face.socket`, `linuxhello-face@.service`). The
//! connection is its standard input and output; see the library for the exchange and what it
//! refuses.
//!
//! Like the Agent and the TPM provider, it marks itself not dumpable and refuses to run unless its
//! own AppArmor profile enforces it (AGENTS.md invariant 3), before it reads anything.
//!
//! C4 container: `faceHelper` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use linuxhello_face_helper::{serve, Howdy, Outcome};

/// The AppArmor profile the helper must run under.
const PROFILE: &str = "linuxhello-face-helper";

/// Where the kernel gives a process its AppArmor label: the AppArmor file first, which is right
/// when several security modules are stacked, then the older shared one.
const LABEL_FILES: [&str; 2] = [
    "/proc/self/attr/apparmor/current",
    "/proc/self/attr/current",
];

/// Whether `label`, the text of a label file, says the helper's profile enforces this process:
/// `linuxhello-face-helper (enforce)`, or a stack of it with `unconfined`. A complain-mode or mixed
/// label, another profile and `unconfined` alone do not count
/// (`only_the_helpers_profile_in_enforce_mode_counts`).
fn enforced(label: &str) -> bool {
    let Some(stack) = label
        .trim_end_matches(['\n', '\0'])
        .strip_suffix(" (enforce)")
    else {
        return false;
    };
    let parts: Vec<&str> = stack.split("//&").collect();
    parts.contains(&PROFILE) && parts.iter().all(|p| *p == PROFILE || *p == "unconfined")
}

/// Makes the process not dumpable and refuses to run unless the helper's profile enforces it.
///
/// # Errors
///
/// The reason the helper must not run, for the journal.
fn guard() -> Result<(), String> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("cannot mark the process not dumpable: {e}"))?;
    let label = LABEL_FILES.iter().find_map(|path| {
        std::fs::read_to_string(path)
            .ok()
            .filter(|label| !label.trim().is_empty())
    });
    match label {
        Some(label) if enforced(&label) => Ok(()),
        label => Err(format!(
            "refusing to run: the AppArmor profile {PROFILE} does not enforce this process (its label is {:?})",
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
    let mut stream = match guard().and_then(|()| connection()) {
        Ok(stream) => stream,
        Err(reason) => {
            eprintln!("linuxhello-face-helper: {reason}");
            return ExitCode::FAILURE;
        }
    };
    match serve(&mut stream, &Howdy::installed()) {
        Outcome::Answered(code) => {
            eprintln!("linuxhello-face-helper: Howdy answered {code}");
            ExitCode::SUCCESS
        }
        Outcome::Refused => {
            eprintln!("linuxhello-face-helper: refused: no account name came");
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
    use super::enforced;

    #[test]
    fn only_the_helpers_profile_in_enforce_mode_counts() {
        assert!(enforced("linuxhello-face-helper (enforce)\n"));
        assert!(enforced("linuxhello-face-helper//&unconfined (enforce)\n"));
        for label in [
            "",
            "unconfined",
            "linuxhello-face-helper (complain)\n",
            "linuxhello-agent (enforce)\n",
            "linuxhello-face-helper//child (enforce)\n",
            "linuxhello-face-helper//&other (enforce)\n",
            "linuxhello-face-helper//&unconfined (mixed)\n",
        ] {
            assert!(!enforced(label), "{label:?}");
        }
    }
}
