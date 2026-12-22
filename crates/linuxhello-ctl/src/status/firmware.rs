//! `doctor --before-firmware-update`: which users would lose their PIN key, and which passkeys
//! would be lost, if the TPM were cleared.
//!
//! A firmware update, or "clear TPM" in the firmware setup, can clear the Trusted Platform Module
//! (TPM). A cleared TPM no longer holds the root key that a user's PIN opens, so that PIN stops
//! working, and the only way back is the reset after a forgotten PIN, which deletes the PIN
//! record and lets the user set up a new PIN (ADR-0003). Login then falls through to the
//! account password (ADR-0023), so the advice before the update is to make sure every user named
//! here knows theirs.
//!
//! The check lists every uid that has a PIN record (`<state root>/<uid>/pin-root.toml`), without
//! parsing it: a damaged record still stands for a key the user would lose. It reads only the
//! state directory, asks no service and writes nothing
//! (`before_a_firmware_update_doctor_asks_no_service_and_writes_nothing`). It does not ask the
//! TPM provider whether the keys still load (ADR-0024, point 5). A state directory it cannot read
//! is a failure, never "nothing at stake"
//! (`before_a_firmware_update_doctor_does_not_say_nothing_is_at_stake_when_it_cannot_read`).
//!
//! Device-bound passkeys are lost in the same way. The check names the websites of those in each
//! user's Credential Index, read through the Agent's own loader with its trust checks
//! (`before_a_firmware_update_doctor_names_the_websites_whose_passkeys_the_tpm_holds`). A list that
//! cannot be trusted is reported and makes the check fail
//! (`before_a_firmware_update_doctor_reports_a_passkey_list_it_cannot_trust`). The index holds only
//! resident passkeys: a non-resident one is recorded nowhere on this machine, so the output says
//! that such passkeys are lost too and not listed.

use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use linuxhello_agent::credindex::CredentialIndex;

/// The name of the PIN record in a user's directory (`FILE_NAME` in the Agent's `pinrecord.rs`,
/// which is private there).
pub(super) const PIN_RECORD_FILE: &str = "pin-root.toml";

/// The heading above the users whose PIN key the TPM holds.
pub(super) const AT_STAKE: &str = "These users have a PIN key that only this TPM holds:";

/// What a TPM clear does to the users listed, and what to do before the update.
pub(super) const ADVICE: &str = "A firmware update, or \"clear TPM\" in the firmware setup, can \
clear the TPM. After that, the PIN of each user above no longer works: they sign in with their \
account password, then choose \"I forgot my PIN\" on the Linux Hello settings page to set up a \
new PIN; their fingers, face and policy stay. Before the update, make sure each of them knows \
their account password.";

/// The heading above the users who have passkeys in the TPM, with the websites.
pub(super) const PASSKEYS_AT_STAKE: &str =
    "These users have passkeys that only this TPM holds, for these websites:";

/// Printed in place of the websites when a user's list of passkeys cannot be trusted or read.
pub(super) const LIST_DAMAGED: &str = "the list of passkeys cannot be trusted or read";

/// What a TPM clear does to the passkeys listed, and what to do before the update.
pub(super) const PASSKEY_ADVICE: &str = "After the TPM is cleared, the passkeys above are gone \
for good. Before the update, make sure each user can sign in to these websites another way, for \
example with a second passkey on another device.";

/// What the list of websites cannot show.
pub(super) const UNLISTED: &str = "Some websites do not have their passkey remembered on this \
computer. Those passkeys are lost too and cannot be listed here, so ask each user which websites \
they use Linux Hello for.";

/// The sentence printed when no user has a PIN key.
pub(super) const NOTHING_AT_STAKE: &str =
    "No user has a PIN key in this TPM: clearing it removes nothing that Linux Hello keeps.";

/// What one user would lose.
struct AtStake {
    /// The user.
    uid: u32,
    /// Whether they have a PIN record.
    pin: bool,
    /// The websites of their passkeys, or `Err` when the list cannot be trusted or read.
    websites: Result<Vec<String>, ()>,
}

/// Prints which users under `user_root` have a PIN record and which websites they have passkeys
/// for, with the user names from `passwd` (the text of `/etc/passwd`), and the advice. Returns the
/// exit code: 0 done, 1 when the state directory could not be read, with the path and the error on
/// `err` and nothing on `out`, or when a user's list of passkeys could not be trusted, with its
/// path on `err` and everything else still on `out`.
pub(super) fn run(user_root: &Path, passwd: &str, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    // The Agent owns its state directory and everything in it.
    let found = owner_of(user_root).and_then(|owner| {
        let index = CredentialIndex::new(user_root, owner);
        at_stake(user_root, &index).map(|users| (index, users))
    });
    let (index, users) = match found {
        Ok(found) => found,
        Err(e) => {
            let _ = writeln!(
                err,
                "could not read the state directory {}: {e}; run as root",
                user_root.display()
            );
            return 1;
        }
    };
    if users.is_empty() {
        let _ = writeln!(out, "{NOTHING_AT_STAKE}");
        return 0;
    }
    if users.iter().any(|user| user.pin) {
        let _ = writeln!(out, "{AT_STAKE}");
        for user in users.iter().filter(|user| user.pin) {
            let _ = writeln!(out, "  {}", label(user.uid, passwd));
        }
        let _ = writeln!(out, "{ADVICE}");
    }
    let mut code = 0;
    if users.iter().any(AtStake::has_passkeys) {
        let _ = writeln!(out, "{PASSKEYS_AT_STAKE}");
        for user in users.iter().filter(|user| user.has_passkeys()) {
            let websites = match &user.websites {
                Ok(websites) => {
                    let printable: Vec<String> = websites.iter().map(|w| printable(w)).collect();
                    printable.join(", ")
                }
                Err(()) => {
                    code = 1;
                    let path = index.path(user.uid);
                    let _ = writeln!(err, "{}: {LIST_DAMAGED}", path.display());
                    LIST_DAMAGED.to_owned()
                }
            };
            let _ = writeln!(out, "  {}: {websites}", label(user.uid, passwd));
        }
        let _ = writeln!(out, "{PASSKEY_ADVICE}");
    }
    let _ = writeln!(out, "{UNLISTED}");
    code
}

impl AtStake {
    /// Whether the user has a passkey in the list, or a list that cannot be read.
    fn has_passkeys(&self) -> bool {
        self.websites.as_ref().map_or(true, |w| !w.is_empty())
    }
}

/// `uid 1000 (anna)`, or `uid 1000` when `passwd` has no such account.
fn label(uid: u32, passwd: &str) -> String {
    match name_of(uid, passwd) {
        Some(name) => format!("uid {uid} ({name})"),
        None => format!("uid {uid}"),
    }
}

/// `website` with everything but printable ASCII escaped. The name came from the program that asked
/// for the passkey, so it could otherwise steer the administrator's terminal
/// (`before_a_firmware_update_doctor_prints_no_control_characters_from_a_website_name`).
fn printable(website: &str) -> String {
    website.escape_default().to_string()
}

/// The owner of the state directory that holds `user_root`, 0 when it does not exist.
fn owner_of(user_root: &Path) -> std::io::Result<u32> {
    match std::fs::metadata(user_root.parent().unwrap_or(user_root)) {
        Ok(meta) => Ok(meta.uid()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// The users under `root` who would lose something, ascending. A root that does not exist has
/// none; one that cannot be listed is the error. An entry whose name is not a decimal `u32` is
/// skipped. The PIN record is only looked at, never opened.
fn at_stake(root: &Path, index: &CredentialIndex) -> std::io::Result<Vec<AtStake>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut users = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(uid) = entry
            .file_name()
            .to_str()
            .filter(|name| name.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let pin = match std::fs::symlink_metadata(entry.path().join(PIN_RECORD_FILE)) {
            Ok(_) => true,
            // Not a directory: no user's state, so no list of passkeys either.
            Err(e) if e.kind() == ErrorKind::NotADirectory => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let user = AtStake {
            uid,
            pin,
            websites: index.tpm_rp_ids(uid).map_err(|_| ()),
        };
        if user.pin || user.has_passkeys() {
            users.push(user);
        }
    }
    users.sort_unstable_by_key(|user| user.uid);
    Ok(users)
}

/// The name of the local account with `uid` in `passwd`, if there is one.
fn name_of(uid: u32, passwd: &str) -> Option<&str> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)?.parse::<u32>().ok()? == uid).then_some(name)
    })
}
