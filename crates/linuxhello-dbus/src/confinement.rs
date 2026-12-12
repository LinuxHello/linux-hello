//! Whether a Linux Hello daemon runs under its own AppArmor profile in enforce mode.
//!
//! Every daemon refuses to start unconfined (AGENTS.md invariant 3, property P-24). The unit
//! checks the profile before the start; the daemon checks it again at its own start, which also
//! covers a start outside the unit. The kernel names a process's profile in its *label*, the text
//! of a file under `/proc/self/attr`. [`enforced`] reads such a label, and [`own_label`] reads the
//! process's own, so that each daemon makes the same check with the same tests.
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

/// Where the kernel gives a process its AppArmor label: the AppArmor file first, which is right
/// when several security modules are stacked, then the older shared one.
pub const LABEL_FILES: [&str; 2] = [
    "/proc/self/attr/apparmor/current",
    "/proc/self/attr/current",
];

/// Whether `label`, the text of a label file, says that `profile` enforces this process:
/// `<profile> (enforce)`, or a stack of it with `unconfined`, as Ubuntu 26.04 starts the units. A
/// complain-mode or mixed label, another profile, a child profile and `unconfined` alone do not
/// count (`only_the_named_profile_in_enforce_mode_counts`, P-24).
#[must_use]
pub fn enforced(label: &str, profile: &str) -> bool {
    let Some(stack) = label
        .trim_end_matches(['\n', '\0'])
        .strip_suffix(" (enforce)")
    else {
        return false;
    };
    let parts: Vec<&str> = stack.split("//&").collect();
    parts.contains(&profile) && parts.iter().all(|p| *p == profile || *p == "unconfined")
}

/// The process's own AppArmor label, from the first of [`LABEL_FILES`] that can be read and is not
/// empty; `None` when there is none, which counts as not confined.
#[must_use]
pub fn own_label() -> Option<String> {
    LABEL_FILES.iter().find_map(|path| {
        std::fs::read_to_string(path)
            .ok()
            .filter(|label| !label.trim().is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::enforced;

    #[test]
    fn only_the_named_profile_in_enforce_mode_counts() {
        let profile = "linuxhello-ctap";
        assert!(enforced("linuxhello-ctap (enforce)\n", profile));
        assert!(enforced(
            "linuxhello-ctap//&unconfined (enforce)\n",
            profile
        ));
        assert!(enforced("linuxhello-ctap (enforce)\0", profile));
        assert!(enforced("linuxhello-ctap (enforce)", profile));
        assert!(enforced(
            "unconfined//&linuxhello-ctap (enforce)\n",
            profile
        ));
        for label in [
            "",
            "unconfined",
            "linuxhello-ctap (complain)\n",
            "linuxhello-agent (enforce)\n",
            "linuxhello-ctap//child (enforce)\n",
            "linuxhello-ctap//&other (enforce)\n",
            "linuxhello-ctap//&unconfined (mixed)\n",
            "linuxhello-ctap (enforce) extra",
            "unconfined (enforce)\n",
        ] {
            assert!(!enforced(label, profile), "{label:?}");
        }
    }
}
