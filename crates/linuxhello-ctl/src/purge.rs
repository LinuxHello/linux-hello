//! The administrator's offline command that removes what Linux Hello keeps for one user:
//! `purge --user <name|uid>`.
//!
//! A uid can be given to a new account after the old one is deleted. The new account would then
//! find the old one's policy layer, PIN record and list of passkeys in the Agent's state directory.
//! `purge` removes `policy.toml`, `pin-root.toml`, `passkey-file.toml` (the sealed password of the
//! person's passkey file, never that file itself), `portable-passkeys.toml` (the list of what is in
//! it) and `credentials.toml` (the Credential Index,
//! with websites and account names) in `<state root>/<uid>`, and then the directory when nothing
//! else is left in it. It touches nothing of any other uid, never follows a
//! link, never claims success it did not have and is safe to repeat
//! (`purge_removes_policy_and_key_blobs_of_one_user`, `purge_does_not_follow_a_link_in_place_of_a_file`,
//! `purge_reports_a_failure_instead_of_claiming_success`, `purge_is_safe_to_repeat`).
//!
//! The PIN record holds the only copy of the user's wrapped root key (ADR-0003, destructive reset):
//! once it is gone, every passkey bound to this device for that uid can no longer be used, and the
//! command says so. ADR-0018 says that only the Agent reads and writes a user's layer; like
//! `policy reset`, this command is the administrator's offline exception, with the same rules: a
//! user is a decimal `u32` or the name of a local account in the text of `/etc/passwd`, so no
//! argument can reach another path. It does not touch the PIN lock file, which the running Agent
//! owns and rewrites from memory.
//!
//! C4 component: `cliCommands` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::io::{self, ErrorKind, Write};
use std::path::Path;

use rustix::fs::AtFlags;

use crate::policy::{fail_with, open_state_root, open_user_directory_in, resolve_user, LAYER_FILE};

/// The name of the PIN record in a user's directory (`FILE_NAME` in the Agent's `pinrecord.rs`,
/// which is private there; `the_file_names_are_the_agents` compares them).
const PIN_RECORD_FILE: &str = "pin-root.toml";

/// The name of the sealed password of the passkey file (`FILE_NAME` in the Agent's
/// `pinrecord/sealed.rs`, which is private there; `the_file_names_are_the_agents` compares them).
const SEALED_PASSWORD_FILE: &str = "passkey-file.toml";

/// The name of the list of portable passkeys (`FILE_NAME` in the Agent's `passkey/portable.rs`, which is
/// private there; `the_file_names_are_the_agents` compares them).
const PORTABLE_LIST_FILE: &str = "portable-passkeys.toml";

/// The name of the Credential Index, the list of the user's passkeys (`FILE_NAME` in the Agent's
/// `credindex.rs`, which is private there; `the_file_names_are_the_agents` compares them).
const INDEX_FILE: &str = "credentials.toml";

/// The usage line printed on every usage error.
const USAGE: &str = "usage: linuxhello-ctl purge --user <name|uid>";

/// Runs `purge` with `args` (the words after the program name) on the state directory `root`,
/// resolving user names in `passwd` (the text of `/etc/passwd`).
///
/// Removes the user's layer, PIN record, sealed password and list of passkeys, each by name in the user's directory
/// opened without following a link, so a link in place of a file is removed and its target is not
/// touched; then
/// removes the directory if it is empty. Stops at the first removal that fails and names its path.
///
/// The result is the exit code: 0 done (also when nothing was stored), 1 failed, 2 usage error.
pub fn run(
    args: &[String],
    root: &Path,
    passwd: &str,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let ["purge", "--user", user] = words.as_slice() else {
        let _ = writeln!(err, "expected: purge --user <name|uid>\n{USAGE}");
        return 2;
    };
    let Some(uid) = resolve_user(user, passwd) else {
        let _ = writeln!(err, "not a number or a local account name\n{USAGE}");
        return 2;
    };
    let user_path = root.join(uid.to_string());
    let nothing = |err: &mut dyn Write| {
        let _ = writeln!(err, "nothing stored for uid {uid}");
        0
    };
    let state = match open_state_root(root) {
        Ok(state) => state,
        Err(e) if e.kind() == ErrorKind::NotFound => return nothing(err),
        Err(e) => return fail_with(root, err, &e),
    };
    let directory = match open_user_directory_in(&state, uid) {
        Ok(directory) => directory,
        Err(e) if e.kind() == ErrorKind::NotFound => return nothing(err),
        Err(e) => return fail_with(&user_path, err, &e),
    };
    let mut removed_any = false;
    for name in [
        LAYER_FILE,
        PIN_RECORD_FILE,
        SEALED_PASSWORD_FILE,
        PORTABLE_LIST_FILE,
        INDEX_FILE,
    ] {
        match rustix::fs::unlinkat(&directory, name, AtFlags::empty()).map_err(io::Error::from) {
            Ok(()) => {
                removed_any = true;
                let _ = writeln!(out, "removed {}", user_path.join(name).display());
                if name == PIN_RECORD_FILE {
                    let _ = writeln!(
                        out,
                        "the passkeys bound to this device for uid {uid} can no longer be used"
                    );
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return fail_with(&user_path.join(name), err, &e),
        }
    }
    drop(directory);
    match rustix::fs::unlinkat(&state, uid.to_string(), AtFlags::REMOVEDIR).map_err(io::Error::from)
    {
        Ok(()) => {
            removed_any = true;
            let _ = writeln!(out, "removed {}", user_path.display());
        }
        Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => {
            let _ = writeln!(out, "kept {}: it holds other files", user_path.display());
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return fail_with(&user_path, err, &e),
    }
    if removed_any {
        0
    } else {
        nothing(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_tempdir;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A passwd text with anna (1000).
    fn passwd() -> String {
        "anna:x:1000:1000::/home/anna:/bin/sh\n".to_string()
    }

    /// Runs the command and returns (exit code, stdout, stderr).
    fn go(root: &Path, words: &[&str]) -> (u8, String, String) {
        let args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args, root, &passwd(), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn the_file_names_are_the_agents() {
        use linuxhello_agent::{
            credindex::CredentialIndex, passkey::portable::PortablePasskeys,
            pinrecord::PinRecordStore,
        };
        let dir = Path::new("/x/1000");
        let records = PinRecordStore::new("/x", 0);
        assert_eq!(records.path(1000), dir.join(PIN_RECORD_FILE));
        assert_eq!(records.sealed_path(1000), dir.join(SEALED_PASSWORD_FILE));
        let portable = PortablePasskeys::new("/x", 0);
        assert_eq!(portable.path(1000), dir.join(PORTABLE_LIST_FILE));
        let index = CredentialIndex::new("/x", 0);
        assert_eq!(index.path(1000), dir.join(INDEX_FILE));
    }

    /// Stores a layer, a PIN record and a list of passkeys for `uid` under `root`, each holding
    /// text naming the uid.
    fn store(root: &Path, uid: u32) {
        let dir = root.join(uid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(LAYER_FILE), format!("layer of {uid}")).unwrap();
        fs::write(dir.join(PIN_RECORD_FILE), format!("record of {uid}")).unwrap();
        fs::write(dir.join(INDEX_FILE), format!("passkeys of {uid}")).unwrap();
        fs::write(dir.join(SEALED_PASSWORD_FILE), format!("sealed of {uid}")).unwrap();
        fs::write(dir.join(PORTABLE_LIST_FILE), format!("list of {uid}")).unwrap();
    }

    #[test]
    fn purge_removes_policy_and_key_blobs_of_one_user() {
        let root = private_tempdir();
        store(root.path(), 1000);
        store(root.path(), 1001);
        let (code, out, _) = go(root.path(), &["purge", "--user", "anna"]);
        assert_eq!(code, 0);
        assert!(
            out.contains("removed") && out.contains("can no longer be used"),
            "{out}"
        );
        assert!(!root.path().join("1000").exists());
        let other = root.path().join("1001");
        assert_eq!(
            fs::read_to_string(other.join(LAYER_FILE)).unwrap(),
            "layer of 1001"
        );
        assert_eq!(
            fs::read_to_string(other.join(PIN_RECORD_FILE)).unwrap(),
            "record of 1001"
        );
        assert_eq!(
            fs::read_to_string(other.join(INDEX_FILE)).unwrap(),
            "passkeys of 1001"
        );
        assert_eq!(
            fs::read_to_string(other.join(SEALED_PASSWORD_FILE)).unwrap(),
            "sealed of 1001"
        );
    }

    #[test]
    fn purge_keeps_a_directory_that_holds_other_files() {
        let root = private_tempdir();
        store(root.path(), 1000);
        let other = root.path().join("1000").join("something-else");
        fs::write(&other, "kept").unwrap();
        let (code, out, _) = go(root.path(), &["purge", "--user", "1000"]);
        assert_eq!(code, 0);
        assert!(out.contains("kept"), "{out}");
        assert!(!root.path().join("1000").join(LAYER_FILE).exists());
        assert!(!root.path().join("1000").join(PIN_RECORD_FILE).exists());
        assert_eq!(fs::read_to_string(other).unwrap(), "kept");
    }

    #[test]
    fn purge_of_a_user_with_no_state_says_so_and_succeeds() {
        let root = private_tempdir();
        let (code, out, err) = go(root.path(), &["purge", "--user", "1000"]);
        assert_eq!(code, 0);
        assert!(out.is_empty());
        assert!(err.contains("nothing stored for uid 1000"), "{err}");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn purge_does_not_follow_a_link_in_place_of_a_file() {
        let root = private_tempdir();
        let outside = private_tempdir();
        let target = outside.path().join("precious");
        fs::write(&target, "not linuxhello's").unwrap();
        let dir = root.path().join("1000");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&target, dir.join(PIN_RECORD_FILE)).unwrap();
        let (code, _, _) = go(root.path(), &["purge", "--user", "1000"]);
        assert_eq!(code, 0);
        assert_eq!(fs::read_to_string(&target).unwrap(), "not linuxhello's");
        assert!(!dir.exists());
    }

    #[test]
    fn purge_refuses_a_user_directory_that_is_a_link() {
        let root = private_tempdir();
        let elsewhere = private_tempdir();
        store(elsewhere.path(), 1000);
        std::os::unix::fs::symlink(elsewhere.path().join("1000"), root.path().join("1000"))
            .unwrap();
        let (code, out, err) = go(root.path(), &["purge", "--user", "1000"]);
        assert_eq!(code, 1);
        assert!(out.is_empty() && !err.is_empty());
        assert!(elsewhere.path().join("1000").join(LAYER_FILE).exists());
        assert!(elsewhere.path().join("1000").join(PIN_RECORD_FILE).exists());
    }

    #[test]
    fn purge_reports_a_failure_instead_of_claiming_success() {
        if fs::metadata("/proc/self").unwrap().uid() == 0 {
            return;
        }
        let root = private_tempdir();
        store(root.path(), 1000);
        let dir = root.path().join("1000");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let (code, out, err) = go(root.path(), &["purge", "--user", "1000"]);
        let still_there = dir.join(LAYER_FILE).exists() && dir.join(PIN_RECORD_FILE).exists();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(code, 1);
        assert!(!out.contains("removed"), "{out}");
        assert!(
            err.contains(LAYER_FILE) && err.contains("ermission denied"),
            "{err}"
        );
        assert!(still_there);
    }

    #[test]
    fn purge_is_safe_to_repeat() {
        let root = private_tempdir();
        store(root.path(), 1000);
        assert_eq!(go(root.path(), &["purge", "--user", "1000"]).0, 0);
        let (code, out, err) = go(root.path(), &["purge", "--user", "1000"]);
        assert_eq!(code, 0);
        assert!(out.is_empty() && err.contains("nothing stored"));
    }

    #[test]
    fn usage_errors_exit_2_and_touch_nothing() {
        let root = private_tempdir();
        store(root.path(), 1000);
        let cases: [&[&str]; 6] = [
            &["purge"],
            &["purge", "--user"],
            &["purge", "--user", "nobody-here"],
            &["purge", "--user", "../1000"],
            &["purge", "--user", "1000", "extra"],
            &["purge", "1000"],
        ];
        for words in cases {
            let (code, out, err) = go(root.path(), words);
            assert_eq!(code, 2, "{words:?}");
            assert!(out.is_empty() && err.contains("usage"), "{words:?}");
        }
        assert!(root.path().join("1000").join(LAYER_FILE).exists());
        assert!(root.path().join("1000").join(PIN_RECORD_FILE).exists());
    }
}
