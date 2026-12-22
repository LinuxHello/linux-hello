//! Whether a caller of the Agent is the Prompt UI that the Agent itself started (ADR-0034, point 3).
//!
//! Responsibility: one pure decision from four facts: the caller's AppArmor profile name, the
//! content of its `/proc/<pid>/cgroup`, its uid, and the uids for which the Agent has started a
//! prompt unit whose request is still waiting. A program of the same user can take the profile name
//! with `aa-exec`, but it cannot enter a system unit's control group, so both must match.
//!
//! Collaborators: none yet. Reading the profile name and the control group of a live caller, and
//! checking that the profile is in enforce mode, come with the Prompt UI (#175).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::collections::BTreeSet;

/// The AppArmor profile the prompt runs under, without the mode the kernel writes after it.
const PROMPT_PROFILE: &str = "linuxhello-prompt";

/// The lowest uid of a person's account, the same bound as in `51-linuxhello-prompt.rules`.
const FIRST_PERSON_UID: u32 = 1000;

/// Returns true only if the caller is the prompt that the Agent started for `uid`.
///
/// `label` is the profile name alone, with no mode such as ` (enforce)`. `cgroup` is the whole of
/// the caller's `/proc/<pid>/cgroup`: exactly the one unified-hierarchy line of the unit
/// `linuxhello-prompt@<uid>.service`, with at most one final newline. `waiting` holds the uids
/// whose prompt unit the Agent started for a request that has not ended. Everything else is
/// refused (`a_prompt_connection_is_accepted_only_from_the_unit_the_agent_started`).
#[must_use]
pub fn is_the_agents_prompt(label: &str, cgroup: &str, uid: u32, waiting: &BTreeSet<u32>) -> bool {
    let line = cgroup.strip_suffix('\n').unwrap_or(cgroup);
    let unit = format!(
        r"0::/system.slice/system-linuxhello\x2dprompt.slice/linuxhello-prompt@{uid}.service"
    );
    label == PROMPT_PROFILE && uid >= FIRST_PERSON_UID && waiting.contains(&uid) && line == unit
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLICE: &str = r"0::/system.slice/system-linuxhello\x2dprompt.slice";

    fn unit_of(uid: u32) -> String {
        format!("{SLICE}/linuxhello-prompt@{uid}.service\n")
    }

    #[test]
    fn a_prompt_connection_is_accepted_only_from_the_unit_the_agent_started() {
        let label = "linuxhello-prompt";
        let own = unit_of(1000);
        let mut waiting = BTreeSet::from([0, 999, 1000]);

        assert!(is_the_agents_prompt(label, &own, 1000, &waiting));
        assert!(is_the_agents_prompt(label, own.trim_end(), 1000, &waiting));

        for other in [
            "",
            "unconfined",
            "linuxhello-prompt-x",
            "linuxhello-prompt//child",
            "linuxhello-prompt//&unconfined",
            "linuxhello-prompt (complain)",
            "linuxhello-agent",
        ] {
            assert!(
                !is_the_agents_prompt(other, &own, 1000, &waiting),
                "label {other:?}"
            );
        }

        let user_slice = r"0::/user.slice/user-1000.slice/user@1000.service/app.slice/linuxhello-prompt@1000.service";
        for (case, cgroup) in [
            String::new(),
            "\n".to_string(),
            user_slice.to_string(),
            format!("{}/child\n", own.trim_end()),
            format!("{own}\n"),
            format!("{own}{own}"),
            format!("1:name=systemd:/x\n{own}"),
            own.replacen("0::", "1:name=systemd:", 1),
            format!(" {own}"),
            unit_of(1001),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !is_the_agents_prompt(label, cgroup, 1000, &waiting),
                "control group case {case}"
            );
        }

        // An account that is not a person's is refused even with a matching unit.
        for uid in [0, 999] {
            assert!(!is_the_agents_prompt(label, &unit_of(uid), uid, &waiting));
        }
        // No request is waiting for this user.
        assert!(!is_the_agents_prompt(label, &unit_of(1001), 1001, &waiting));
        // The request has ended.
        waiting.remove(&1000);
        assert!(!is_the_agents_prompt(label, &own, 1000, &waiting));
    }
}
