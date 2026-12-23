//! Whether a caller of the Agent is the Prompt UI that the Agent itself started (ADR-0034, point 3
//! and the amendment of 2026-12-22).
//!
//! Responsibility: one pure decision from four facts: the caller's AppArmor label, the systemd unit
//! its process is in, its uid, and the uids for which the Agent has started a prompt unit whose
//! request is still waiting. A program of the same user can take the profile with `aa-exec`, but it
//! cannot enter a system unit, so both must match.
//!
//! Collaborators: `crate::bus::systemd` reads the facts of a live caller and calls this. The
//! members `GetPasskeyRequest`, `GetPasskeyAccounts`, `ChoosePasskeyAccount`, `GetPasskeyNotices`, `GetPasskeyMethods`, `RefusePasskeyRequest` and `ExpectPasskeyPin`
//! use the answer (#639, #642, #652).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::collections::BTreeSet;

/// The AppArmor profile the prompt runs under.
const PROMPT_PROFILE: &str = "linuxhello-prompt";

/// The lowest uid of a person's account, the same bound as in `51-linuxhello-prompt.rules`.
const FIRST_PERSON_UID: u32 = 1000;

/// What the Agent may take a caller for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptPeer {
    /// Not the prompt, or a fact about the caller could not be read.
    Refused,
    /// The prompt by its process number, which could have been reused since the caller connected.
    /// It may show the request and pass a PIN on.
    Unpinned,
    /// The prompt, asked about through a handle that keeps pointing at the calling process.
    Pinned,
}

impl PromptPeer {
    /// Whether a click in this window may count as presence: only from a pinned process
    /// (`a_click_counts_only_from_a_process_the_bus_pinned`).
    #[must_use]
    pub const fn click_may_count(self) -> bool {
        matches!(self, Self::Pinned)
    }
}

/// Returns true only if the caller is the prompt that the Agent started for `uid`.
///
/// `label` is the caller's AppArmor label with its mode, as the bus gives it. `unit` is the object
/// path systemd answers for the unit the caller's process is in. `waiting` holds the uids whose
/// prompt unit the Agent started for a request that has not ended. Everything else is refused
/// (`a_prompt_connection_is_accepted_only_from_the_unit_the_agent_started`).
#[must_use]
pub fn is_the_agents_prompt(label: &str, unit: &str, uid: u32, waiting: &BTreeSet<u32>) -> bool {
    // systemd writes `linuxhello-prompt@<uid>.service` this way in an object path.
    let own = format!("/org/freedesktop/systemd1/unit/linuxhello_2dprompt_40{uid}_2eservice");
    enforced(label) && uid >= FIRST_PERSON_UID && waiting.contains(&uid) && unit == own
}

/// Whether `label` says that the prompt's profile enforces the process: `linuxhello-prompt
/// (enforce)`, or a stack of it with `unconfined`. Complain mode, a child profile and a stack with
/// any other profile do not count (`only_the_prompt_profile_in_enforce_mode_counts`).
fn enforced(label: &str) -> bool {
    let Some(stack) = label
        .trim_end_matches(['\n', '\0'])
        .strip_suffix(" (enforce)")
    else {
        return false;
    };
    let mut parts = stack.split("//&");
    parts.clone().any(|p| p == PROMPT_PROFILE)
        && parts.all(|p| p == PROMPT_PROFILE || p == "unconfined")
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: &str = "linuxhello-prompt (enforce)";

    fn unit_of(uid: u32) -> String {
        format!("/org/freedesktop/systemd1/unit/linuxhello_2dprompt_40{uid}_2eservice")
    }

    #[test]
    fn a_prompt_connection_is_accepted_only_from_the_unit_the_agent_started() {
        let own = unit_of(1000);
        let mut waiting = BTreeSet::from([0, 999, 1000]);
        assert!(is_the_agents_prompt(LABEL, &own, 1000, &waiting));

        for (case, unit) in [
            String::new(),
            "/".to_string(),
            "linuxhello-prompt@1000.service".to_string(),
            "/org/freedesktop/systemd1/unit/user_401000_2eservice".to_string(),
            "/org/freedesktop/systemd1/unit/session_2d2_2escope".to_string(),
            format!("{own}/child"),
            format!("{own}\n"),
            format!(" {own}"),
            unit_of(1001),
            unit_of(10000),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !is_the_agents_prompt(LABEL, &unit, 1000, &waiting),
                "unit number {case} of the list"
            );
        }

        // An account that is not a person's is refused even with a matching unit.
        for uid in [0, 999] {
            assert!(!is_the_agents_prompt(LABEL, &unit_of(uid), uid, &waiting));
        }
        // No request is waiting for this user.
        assert!(!is_the_agents_prompt(LABEL, &unit_of(1001), 1001, &waiting));
        // The request has ended.
        waiting.remove(&1000);
        assert!(!is_the_agents_prompt(LABEL, &own, 1000, &waiting));
    }

    #[test]
    fn only_the_prompt_profile_in_enforce_mode_counts() {
        for label in [
            "linuxhello-prompt (enforce)",
            "linuxhello-prompt (enforce)\0",
            "linuxhello-prompt (enforce)\n",
            "linuxhello-prompt//&unconfined (enforce)",
            "unconfined//&linuxhello-prompt (enforce)",
        ] {
            assert!(enforced(label), "{label:?}");
        }
        for label in [
            "",
            "unconfined",
            "unconfined (enforce)",
            "linuxhello-prompt",
            "linuxhello-prompt (complain)",
            "linuxhello-prompt (mixed)",
            "linuxhello-prompt (unconfined)",
            "linuxhello-prompt-x (enforce)",
            "linuxhello-prompt//child (enforce)",
            "linuxhello-prompt//&linuxhello-agent (enforce)",
            "linuxhello-agent (enforce)",
        ] {
            assert!(!enforced(label), "{label:?}");
        }
    }

    #[test]
    fn a_click_counts_only_from_a_process_the_bus_pinned() {
        assert!(PromptPeer::Pinned.click_may_count());
        assert!(!PromptPeer::Unpinned.click_may_count());
        assert!(!PromptPeer::Refused.click_may_count());
    }
}
