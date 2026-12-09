//! The uhid helper `linuxhello-ctap`: refuses to run unless its AppArmor profile enforces it, then
//! owns `io.github.LinuxHello.Ctap1` on the system bus and creates and removes each user's virtual
//! security key when the Agent asks (ADR-0030; #543). Every key goes when the process ends.
//!
//! C4 container: `ctapHelper`

#![forbid(unsafe_code)]

use std::process::ExitCode;

use linuxhello_ctap::bus::serve;
use linuxhello_ctap::{DevUhid, Keys};
use zbus::connection::Builder;

/// The AppArmor profile the helper must run under.
const PROFILE: &str = "linuxhello-ctap";

/// Where the kernel gives a process its AppArmor label: the AppArmor file first, which is right
/// when several security modules are stacked, then the older shared one.
const LABEL_FILES: [&str; 2] = [
    "/proc/self/attr/apparmor/current",
    "/proc/self/attr/current",
];

/// Whether `label`, the text of a label file, says the helper's profile enforces this process:
/// `linuxhello-ctap (enforce)`, or a stack of it with `unconfined`, as Ubuntu 26.04 starts the
/// unit. A complain-mode or mixed label, another profile, a child profile and `unconfined` alone do
/// not count (`only_the_helpers_profile_in_enforce_mode_counts`, P-24).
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

/// The process's own AppArmor label, from the first label file that can be read and is not empty;
/// `None` when there is none, which counts as not confined.
fn own_label() -> Option<String> {
    LABEL_FILES.iter().find_map(|path| {
        std::fs::read_to_string(path)
            .ok()
            .filter(|label| !label.trim().is_empty())
    })
}

/// Refuses to run unconfined, then serves the interface until the process is stopped. The unit
/// checks the profile too, before the start; this check also covers a start outside the unit
/// (AGENTS.md invariant 3).
fn main() -> ExitCode {
    match own_label() {
        Some(label) if enforced(&label) => {}
        label => {
            eprintln!(
                "linuxhello-ctap: refusing to run: the AppArmor profile {PROFILE} does not enforce \
                 this process (label: {})",
                label.as_deref().map_or("none", str::trim)
            );
            return ExitCode::FAILURE;
        }
    }
    let result = futures_lite::future::block_on(async {
        let builder = Builder::system();
        let _connection = serve(builder, Keys::new(DevUhid), || {
            std::fs::read_to_string("/etc/passwd").unwrap_or_default()
        })
        .await?;
        // The keys live as long as the connection's object, that is, until the process ends.
        std::future::pending::<()>().await;
        Ok::<(), zbus::Error>(())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "linuxhello-ctap: cannot serve {}: {e}",
                linuxhello_ctap::bus::CTAP_BUS_NAME
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::enforced;

    #[test]
    fn only_the_helpers_profile_in_enforce_mode_counts() {
        assert!(enforced("linuxhello-ctap (enforce)\n"));
        assert!(enforced("linuxhello-ctap//&unconfined (enforce)\n"));
        for label in [
            "",
            "unconfined",
            "linuxhello-ctap (complain)\n",
            "linuxhello-agent (enforce)\n",
            "linuxhello-ctap//child (enforce)\n",
            "linuxhello-ctap//&other (enforce)\n",
            "linuxhello-ctap//&unconfined (mixed)\n",
            "linuxhello-ctap (enforce) extra",
        ] {
            assert!(!enforced(label), "{label:?}");
        }
    }
}
