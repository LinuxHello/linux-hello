//! `doctor --before-firmware-update`: which users would lose their PIN key if the TPM were cleared.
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
//! Device-bound passkeys are lost in the same way; they are listed here once the Agent keeps a
//! list of them (the Credential Index, issue 157).

use std::io::{ErrorKind, Write};
use std::path::Path;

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

/// The sentence printed when no user has a PIN key.
pub(super) const NOTHING_AT_STAKE: &str =
    "No user has a PIN key in this TPM: clearing it removes nothing that Linux Hello keeps.";

/// Prints which users under `user_root` have a PIN record, with their names from `passwd` (the
/// text of `/etc/passwd`), and the advice. Returns the exit code: 0 done, 1 when the state
/// directory could not be read, with the path and the error on `err` and nothing on `out`.
pub(super) fn run(user_root: &Path, passwd: &str, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let uids = match uids_with_a_pin_record(user_root) {
        Ok(uids) => uids,
        Err(e) => {
            let _ = writeln!(
                err,
                "could not read the state directory {}: {e}; run as root",
                user_root.display()
            );
            return 1;
        }
    };
    if uids.is_empty() {
        let _ = writeln!(out, "{NOTHING_AT_STAKE}");
        return 0;
    }
    let _ = writeln!(out, "{AT_STAKE}");
    for uid in uids {
        match name_of(uid, passwd) {
            Some(name) => {
                let _ = writeln!(out, "  uid {uid} ({name})");
            }
            None => {
                let _ = writeln!(out, "  uid {uid}");
            }
        }
    }
    let _ = writeln!(out, "{ADVICE}");
    0
}

/// The uids under `root` whose directory holds a PIN record, ascending. A root that does not
/// exist has none; one that cannot be listed is the error. An entry whose name is not a decimal
/// `u32` is skipped, and the record is only looked at, never opened.
fn uids_with_a_pin_record(root: &Path) -> std::io::Result<Vec<u32>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut uids = Vec::new();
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
        match std::fs::symlink_metadata(entry.path().join(PIN_RECORD_FILE)) {
            Ok(_) => uids.push(uid),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(e),
        }
    }
    uids.sort_unstable();
    Ok(uids)
}

/// The name of the local account with `uid` in `passwd`, if there is one.
fn name_of(uid: u32, passwd: &str) -> Option<&str> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)?.parse::<u32>().ok()? == uid).then_some(name)
    })
}
