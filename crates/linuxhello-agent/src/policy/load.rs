//! Reading the policy files from disk: every `*.toml` in the admin directory and
//! the user's file, merged by `merge`. It fails closed: an admin directory or
//! file that cannot be examined, is not owned by the admin owner or is writable
//! by group or others, a directory that cannot be listed, a file that is not a
//! regular file, is too large, cannot be read, is not UTF-8 or does not parse,
//! and a contradictory merge all give the PIN-only state (policy-semantics.md,
//! *Fail closed*; invariant 3). Only a path that does not exist counts as
//! absent. When the user's layer is at fault and the admin layers are sound, the
//! PIN-only state keeps what the admin layers demand, so a user's file can never
//! lower an admin rule (`damaged_user_layer_does_not_remove_admin_rules`).

use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::policy::defaults::default_layer;
use crate::policy::merge::{merge, Effective};
use crate::policy::restrict::Contradiction;
use crate::policy::schema::{parse_layer, Layer};
use crate::policy::schema::{RpPrompt, RpProvider};

/// The largest policy file the loader reads, in bytes. A larger file is refused.
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

/// The result of a policy load attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Policy {
    /// Every layer read and merged without contradiction.
    Effective(Effective),
    /// Fail closed: returns a minimal PIN-only policy.
    PinOnly(PinOnly),
}

/// Which layer a failed load blamed. It is one of three fixed words, so an audit record can name
/// the fault without any text from a policy file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The admin directory or one of its files, or the admin layers contradict each other.
    AdminLayer,
    /// The user's layer could not be read or parsed, or contradicts the admin layers.
    UserLayer,
}

impl Fault {
    /// The fixed word that names the fault in the journal.
    pub fn word(self) -> &'static str {
        match self {
            Self::AdminLayer => "admin_layer",
            Self::UserLayer => "user_layer",
        }
    }
}

/// The state returned when policy loading fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinOnly {
    /// Which layer the load blamed (`pin_only_fallback_is_audited_with_its_reason`).
    pub fault: Fault,
    /// The PIN-only layer: every context allows `pin` only and biometrics are
    /// off. When the admin layers could be read (the user's layer was at fault)
    /// it keeps their PIN rules, factor counts and relying-party classes;
    /// otherwise it is built from the defaults, with one factor and no class.
    pub layer: Layer,
    /// Always `RpProvider::Tpm`: the least any relying party gets.
    pub rp_provider: RpProvider,
    /// Always `RpPrompt::Reverify`: the least any relying party gets.
    pub rp_prompt: RpPrompt,
    /// Always 1: the least any relying party gets; a class in `layer` may ask for more.
    pub rp_factors: u32,
    /// Why the load failed (names the file, never its content).
    pub reason: String,
}

/// Loads the effective policy from the provided paths.
///
/// Admin files are all `*.toml` files in `admin_dir`, read in file-name order.
/// If `admin_dir` or `user_file` does not exist, it contributes nothing. Any
/// other failure to examine one of them is an error, never "absent"
/// (`admin_dir_that_cannot_be_examined_leaves_only_pin`).
///
/// Returns `PinOnly` if:
/// - [`admin_layers`] refuses the admin directory or one of its files.
/// - `user_file` exists but cannot be examined or read, is not a regular file,
///   is too large, is not UTF-8, or fails `parse_layer`.
/// - `merge` returns a contradiction.
///
/// When the admin layers merge without the user's layer, the fault is the user
/// layer's and the PIN-only state is built on the admin layers
/// (`damaged_user_layer_does_not_remove_admin_rules`,
/// `pin_only_state_is_never_weaker_than_the_admin_layer`).
///
/// The reason names the path and what is wrong, never the file's content
/// (`pin_only_reason_names_the_file_not_its_content`).
pub fn load(admin_dir: &Path, user_file: &Path, admin_owner_uid: u32) -> Policy {
    let (admin, bad_file) = match read_admin_layers(admin_dir, admin_owner_uid) {
        Ok(read) => read,
        Err(reason) => {
            return Policy::PinOnly(create_pin_only_state(None, Fault::AdminLayer, reason))
        }
    };
    if let Some(reason) = bad_file {
        // One admin file cannot be trusted: the files that can still count, so that a typo in one
        // does not lower the minimum length, the lockout or the factors of the others
        // (`a_fault_in_one_admin_file_keeps_the_rules_of_the_others`, R-10, #352).
        let base = merge(&admin, None).ok();
        return Policy::PinOnly(create_pin_only_state(
            base.as_ref(),
            Fault::AdminLayer,
            reason,
        ));
    }

    let user_layer = match read_optional_layer(user_file) {
        Ok(layer) => layer,
        Err(what) => return user_layer_failure(&admin, describe(user_file, &what)),
    };

    match merge(&admin, user_layer.as_ref()) {
        Ok(effective) => Policy::Effective(effective),
        Err(contradiction) => {
            let reason = match contradiction {
                Contradiction::ClassConflict(name) => {
                    format!("merge: contradiction ClassConflict({name})")
                }
                Contradiction::MaxLengthBelowMinLength => {
                    "merge: contradiction MaxLengthBelowMinLength".to_string()
                }
                Contradiction::AllClassesDisallowed => {
                    "merge: contradiction AllClassesDisallowed".to_string()
                }
            };
            // The fault is the user's only when the admin layers merge without it
            // (`contradictory_admin_layers_are_not_blamed_on_the_user_layer`, R-14, #356).
            if user_layer.is_some() && merge(&admin, None).is_ok() {
                user_layer_failure(&admin, reason)
            } else {
                Policy::PinOnly(create_pin_only_state(None, Fault::AdminLayer, reason))
            }
        }
    }
}

/// Reads and parses every `*.toml` file of the admin directory, in file-name
/// order. A directory that does not exist gives no layers.
///
/// # Errors
///
/// A reason of the form `"<path>: <what is wrong>"` when the directory or its
/// parent cannot be examined, is not a directory, is not owned by
/// `admin_owner_uid` or is writable by group or others; when the directory
/// cannot be listed; and when a file is not a regular file (a symbolic link
/// included), has the wrong owner or mode, is larger than
/// [`MAX_POLICY_FILE_BYTES`], cannot be read, is not UTF-8 or does not parse.
pub fn admin_layers(admin_dir: &Path, admin_owner_uid: u32) -> Result<Vec<Layer>, String> {
    match read_admin_layers(admin_dir, admin_owner_uid)? {
        (layers, None) => Ok(layers),
        (_, Some(reason)) => Err(reason),
    }
}

/// The admin layers that could be read, and the reason for the first file that could not (the
/// files after it are still read). A fault of the directory itself is an error: nothing in it
/// can be trusted then.
fn read_admin_layers(
    admin_dir: &Path,
    admin_owner_uid: u32,
) -> Result<(Vec<Layer>, Option<String>), String> {
    let metadata = match fs::metadata(admin_dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(_) => return Err(describe(admin_dir, "cannot be examined")),
    };
    if !metadata.is_dir() {
        return Err(describe(admin_dir, "is not a directory"));
    }
    check_owner_and_mode(&metadata, admin_owner_uid).map_err(|what| describe(admin_dir, &what))?;
    if let Some(parent) = admin_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        let parent_metadata =
            fs::metadata(parent).map_err(|_| describe(parent, "cannot be examined"))?;
        check_owner_and_mode(&parent_metadata, admin_owner_uid)
            .map_err(|what| describe(parent, &what))?;
    }

    let entries = fs::read_dir(admin_dir).map_err(|_| describe(admin_dir, "cannot be listed"))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| describe(admin_dir, "cannot be listed"))?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "toml") {
            paths.push(path);
        }
    }
    paths.sort();

    let mut layers = Vec::new();
    let mut first_fault = None;
    for path in paths {
        match read_layer(&path, Some(admin_owner_uid)) {
            Ok(layer) => layers.push(layer),
            Err(what) => {
                first_fault.get_or_insert_with(|| describe(&path, &what));
            }
        }
    }
    Ok((layers, first_fault))
}

/// Reads the layer at `path`, or `None` when nothing exists there.
///
/// # Errors
///
/// `"cannot be examined"` when the path cannot be looked at for any reason but
/// not existing, and every error of [`read_layer`].
fn read_optional_layer(path: &Path) -> Result<Option<Layer>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_layer(path, None).map(Some),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err("cannot be examined".to_string()),
    }
}

/// Reads one policy file and parses it as a layer. The file is opened once and
/// every check after that is made on the open file, not on the path again. With
/// `owner`, the file must be owned by that uid and not writable by group or
/// others.
///
/// # Errors
///
/// What is wrong, without the file's content: `"is not a regular file"` (also for
/// a symbolic link, a FIFO or a device), `"cannot be read"`, the errors of
/// [`check_owner_and_mode`], `"is too large"`, `"is not UTF-8"` or
/// `"does not parse"` (never `parse_layer`'s message, which quotes the file).
fn read_layer(path: &Path, owner: Option<u32>) -> Result<Layer, String> {
    let file = open_regular(path).map_err(|e| {
        if e.kind() == ErrorKind::InvalidInput {
            "is not a regular file".to_string()
        } else {
            "cannot be read".to_string()
        }
    })?;
    let metadata = file.metadata().map_err(|_| "cannot be read".to_string())?;
    if let Some(owner) = owner {
        check_owner_and_mode(&metadata, owner)?;
    }
    if metadata.len() > MAX_POLICY_FILE_BYTES {
        return Err("is too large".to_string());
    }
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot be read".to_string())?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_POLICY_FILE_BYTES) {
        return Err("is too large".to_string());
    }
    let text = String::from_utf8(bytes).map_err(|_| "is not UTF-8".to_string())?;
    parse_layer(&text).map_err(|_| "does not parse".to_string())
}

/// Opens `path` for reading as it is: a symbolic link in its place is not followed, a FIFO does not
/// block the open, and only a regular file is returned. The checks are made on the open file, not
/// on the path, so nothing can be swapped in between a check and the open. The Agent's state
/// directory belongs to its own, less privileged account, whose files the Agent must not trust to
/// be what their names say (`a_link_in_place_of_a_users_layer_is_not_followed`,
/// `a_fifo_in_place_of_a_record_is_untrusted_and_does_not_block`, R-27, #369).
///
/// # Errors
///
/// The error of the open (`NotFound` when there is nothing), or [`ErrorKind::InvalidInput`] for a
/// symbolic link and for anything else that is not a regular file.
pub(crate) fn open_regular(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(flags.bits()).unwrap_or(0))
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
                std::io::Error::new(ErrorKind::InvalidInput, "a symbolic link")
            } else {
                e
            }
        })?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Checks that the file or directory behind `metadata` is owned by
/// `expected_uid` and has neither the group- nor the other-write bit (`0o022`) set.
///
/// # Errors
///
/// `"not owned by uid <n>"` or `"writable by group or others"`.
fn check_owner_and_mode(metadata: &fs::Metadata, expected_uid: u32) -> Result<(), String> {
    if metadata.uid() != expected_uid {
        return Err(format!("not owned by uid {expected_uid}"));
    }
    // Group (0o020) and other (0o002) write bits.
    if metadata.mode() & 0o022 != 0 {
        return Err("writable by group or others".to_string());
    }
    Ok(())
}

/// A reason of the form `"<path>: <what is wrong>"`.
fn describe(path: &Path, what: &str) -> String {
    format!("{}: {what}", path.to_string_lossy())
}

/// The PIN-only state for a fault of the user's layer: built on the admin layers
/// when they merge on their own, and on the defaults when they do not.
fn user_layer_failure(admin: &[Layer], reason: String) -> Policy {
    let base = merge(admin, None).ok();
    Policy::PinOnly(create_pin_only_state(
        base.as_ref(),
        Fault::UserLayer,
        reason,
    ))
}

/// The PIN-only state: every context `pin` only, biometrics off, relying parties
/// at least `tpm`, `reverify`, one factor (`pin_only_state_requires_tpm_and_reverify`).
///
/// Without `base` (the admin layers are at fault or absent) it has the default
/// PIN rules, one factor in every context and no rp_class. With `base`, the
/// effective policy of the admin layers alone, it keeps that policy's PIN rules,
/// each context's factor count and the admin's relying-party classes, so it is
/// never weaker than what the admin layers demand
/// (`pin_only_state_is_never_weaker_than_the_admin_layer`). A context that then
/// needs two factors is unsatisfiable, not lowered (invariant 3).
fn create_pin_only_state(base: Option<&Effective>, fault: Fault, reason: String) -> PinOnly {
    let mut layer = base.map_or_else(default_layer, |effective| effective.layer.clone());
    for context in layer.context.values_mut() {
        context.methods = vec!["pin".to_string()];
        if base.is_none() || context.factors.is_none() {
            context.factors = Some(1);
        }
    }
    let defaults = default_layer().methods;
    if layer.methods.is_none() {
        layer.methods = defaults;
    }
    if let Some(methods) = layer.methods.as_mut() {
        methods.biometrics_allowed = Some(false);
    }
    if base.is_none() {
        layer.rp_class.clear();
    }

    PinOnly {
        fault,
        layer,
        rp_provider: RpProvider::Tpm,
        rp_prompt: RpPrompt::Reverify,
        rp_factors: 1,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::merge::merge;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// A temporary admin directory (mode 0o755) and a user file path outside it,
    /// and the current user's uid, which owns both.
    fn setup() -> (TempDir, PathBuf, PathBuf, u32) {
        let tmp = crate::private_tempdir();
        // The parent of the admin directory is checked too; a umask may leave it group-writable.
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let admin_dir = tmp.path().join("admin.d");
        fs::create_dir(&admin_dir).unwrap();
        fs::set_permissions(&admin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let user_file = tmp.path().join("user.toml");
        let uid = fs::metadata(&admin_dir).unwrap().uid();
        (tmp, admin_dir, user_file, uid)
    }

    fn write(path: &Path, content: &[u8], mode: u32) {
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn reason(policy: Policy) -> String {
        match policy {
            Policy::PinOnly(pin) => pin.reason,
            Policy::Effective(_) => panic!("expected the PIN-only state"),
        }
    }

    #[test]
    fn missing_files_use_defaults() {
        let (tmp, _, _, uid) = setup();
        let policy = load(
            &tmp.path().join("absent.d"),
            &tmp.path().join("absent.toml"),
            uid,
        );
        assert_eq!(policy, Policy::Effective(merge(&[], None).unwrap()));
    }

    #[test]
    fn readable_files_are_merged() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-site.toml"),
            b"[pin]\nmin_length = 8",
            0o644,
        );
        write(&user_file, b"[pin]\nlockout_attempts = 3", 0o644);
        let Policy::Effective(effective) = load(&admin_dir, &user_file, uid) else {
            panic!("expected an effective policy");
        };
        let pin = effective.layer.pin.unwrap();
        assert_eq!((pin.min_length, pin.lockout_attempts), (Some(8), Some(3)));
    }

    #[test]
    fn unparseable_user_file_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&user_file, b"invalid = toml", 0o644);
        assert!(reason(load(&admin_dir, &user_file, uid)).ends_with("user.toml: does not parse"));
    }

    #[test]
    fn unparseable_admin_file_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&admin_dir.join("10-site.toml"), b"invalid = toml", 0o644);
        assert!(reason(load(&admin_dir, &user_file, uid)).ends_with("10-site.toml: does not parse"));
    }

    #[test]
    fn a_fault_in_one_admin_file_keeps_the_rules_of_the_others() {
        // R-10, #352: a typo in one admin file used to give the defaults (six characters, five
        // tries, one factor) and drop what the good file demanded.
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-site.toml"),
            b"[pin]\nmin_length = 12\nlockout_attempts = 3\n\
              [context.sudo]\nmethods = [\"pin\", \"fingerprint\"]\nfactors = 2\n",
            0o644,
        );
        write(
            &admin_dir.join("20-typo.toml"),
            b"[pin]\nmin_lenght = 4\n",
            0o644,
        );
        let Policy::PinOnly(pin) = load(&admin_dir, &user_file, uid) else {
            panic!("expected the PIN-only state");
        };
        assert!(
            pin.reason.ends_with("20-typo.toml: does not parse"),
            "{}",
            pin.reason
        );
        let rules = pin.layer.pin.expect("the PIN rules of the good file");
        assert_eq!(
            (rules.min_length, rules.lockout_attempts),
            (Some(12), Some(3))
        );
        assert_eq!(pin.layer.context["sudo"].factors, Some(2));
        for ctx in pin.layer.context.values() {
            assert_eq!(ctx.methods, vec!["pin".to_string()]);
        }
    }

    #[test]
    fn non_utf8_file_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&admin_dir.join("10-site.toml"), &[0xff, 0xfe], 0o644);
        assert!(reason(load(&admin_dir, &user_file, uid)).ends_with("10-site.toml: is not UTF-8"));
    }

    #[test]
    fn unlistable_admin_dir_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        if uid == 0 {
            eprintln!("skipped: root can list a directory with mode 0o000");
            return;
        }
        fs::set_permissions(&admin_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let policy = load(&admin_dir, &user_file, uid);
        fs::set_permissions(&admin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(reason(policy).ends_with("admin.d: cannot be listed"));
    }

    #[test]
    fn admin_file_writable_by_others_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-site.toml"),
            b"[pin]\nmin_length = 8",
            0o666,
        );
        assert!(reason(load(&admin_dir, &user_file, uid))
            .ends_with("10-site.toml: writable by group or others"));
    }

    #[test]
    fn admin_dir_writable_by_others_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        fs::set_permissions(&admin_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(reason(load(&admin_dir, &user_file, uid))
            .ends_with("admin.d: writable by group or others"));
    }

    #[test]
    fn admin_file_with_wrong_owner_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-site.toml"),
            b"[pin]\nmin_length = 8",
            0o644,
        );
        let wrong = uid + 1;
        assert!(reason(load(&admin_dir, &user_file, wrong))
            .ends_with(&format!("admin.d: not owned by uid {wrong}")));
    }

    #[test]
    fn contradictory_merge_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-site.toml"),
            b"[pin]\nmax_length = 8",
            0o644,
        );
        write(&user_file, b"[pin]\nmin_length = 10", 0o644);
        assert_eq!(
            reason(load(&admin_dir, &user_file, uid)),
            "merge: contradiction MaxLengthBelowMinLength"
        );
    }

    #[test]
    fn pin_only_state_requires_tpm_and_reverify() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&user_file, b"invalid = toml", 0o644);
        let Policy::PinOnly(pin) = load(&admin_dir, &user_file, uid) else {
            panic!("expected the PIN-only state");
        };
        assert_eq!(pin.rp_provider, RpProvider::Tpm);
        assert_eq!(pin.rp_prompt, RpPrompt::Reverify);
        assert_eq!(pin.rp_factors, 1);
        assert_eq!(pin.layer.pin, default_layer().pin);
        assert_eq!(
            pin.layer.methods.as_ref().unwrap().biometrics_allowed,
            Some(false)
        );
        assert_eq!(pin.layer.context.len(), 4);
        for ctx in pin.layer.context.values() {
            assert_eq!(ctx.methods, vec!["pin".to_string()]);
            assert_eq!(ctx.factors, Some(1));
        }
        assert!(pin.layer.rp_class.is_empty());
    }

    #[test]
    fn pin_only_reason_names_the_file_not_its_content() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&admin_dir.join("10-site.toml"), b"secret_marker = 1", 0o644);
        let reason = reason(load(&admin_dir, &user_file, uid));
        assert!(reason.contains("10-site.toml"));
        assert!(!reason.contains("secret_marker"));
    }

    /// An admin file that demands a long PIN, two factors for `sudo` and a strict class.
    const STRICT_ADMIN: &[u8] = b"[pin]\nmin_length = 12\n\
        [context.sudo]\nmethods = [\"pin\", \"fingerprint\"]\nfactors = 2\n\
        [rp_class.bank]\nmatch = [\"bank.example\"]\nfactors = 2\nrequire_second_credential = true\n";

    #[test]
    fn admin_dir_that_cannot_be_examined_leaves_only_pin() {
        let (tmp, admin_dir, user_file, uid) = setup();
        if uid == 0 {
            eprintln!("skipped: root can look into a directory with mode 0o000");
            return;
        }
        write(
            &admin_dir.join("10-site.toml"),
            b"[methods]\nbiometrics_allowed = false",
            0o644,
        );
        let outside = crate::private_tempdir();
        let user_file = outside.path().join(user_file.file_name().unwrap());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o000)).unwrap();
        let policy = load(&admin_dir, &user_file, uid);
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(reason(policy.clone()).ends_with("admin.d: cannot be examined"));
        assert_eq!(policy.methods_for("login").methods, vec!["pin".to_string()]);
    }

    #[test]
    fn admin_dir_parent_writable_by_others_leaves_only_pin() {
        let (tmp, admin_dir, user_file, uid) = setup();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(reason(load(&admin_dir, &user_file, uid)).ends_with("writable by group or others"));
    }

    #[test]
    fn admin_file_that_is_not_a_regular_file_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        fs::create_dir(admin_dir.join("10-site.toml")).unwrap();
        assert!(reason(load(&admin_dir, &user_file, uid))
            .ends_with("10-site.toml: is not a regular file"));
    }

    #[test]
    fn symlinked_admin_file_leaves_only_pin() {
        let (tmp, admin_dir, user_file, uid) = setup();
        let target = tmp.path().join("elsewhere.toml");
        write(&target, b"[pin]\nmin_length = 8", 0o644);
        std::os::unix::fs::symlink(&target, admin_dir.join("10-site.toml")).unwrap();
        assert!(reason(load(&admin_dir, &user_file, uid))
            .ends_with("10-site.toml: is not a regular file"));
    }

    #[test]
    fn oversized_admin_file_leaves_only_pin() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        let size = usize::try_from(MAX_POLICY_FILE_BYTES).unwrap();
        let mut text = b"[pin]\nmin_length = 8\n#".to_vec();
        text.resize(size, b'a');
        write(&admin_dir.join("10-site.toml"), &text, 0o644);
        assert!(matches!(
            load(&admin_dir, &user_file, uid),
            Policy::Effective(_)
        ));
        text.push(b'a');
        write(&admin_dir.join("10-site.toml"), &text, 0o644);
        assert!(reason(load(&admin_dir, &user_file, uid)).ends_with("10-site.toml: is too large"));
    }

    #[test]
    fn damaged_user_layer_does_not_remove_admin_rules() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&admin_dir.join("10-site.toml"), STRICT_ADMIN, 0o644);
        for damaged in [&b"invalid = toml"[..], &[0xff, 0xfe][..]] {
            write(&user_file, damaged, 0o644);
            let policy = load(&admin_dir, &user_file, uid);
            assert!(matches!(policy, Policy::PinOnly(_)));
            assert_eq!(policy.pin_rules().min_length, 12);
            let sudo = policy.methods_for("sudo");
            assert_eq!(sudo.methods, vec!["pin".to_string()]);
            assert_eq!(sudo.factors, 2);
            assert!(sudo.unsatisfiable);
        }
    }

    #[test]
    fn pin_only_state_is_never_weaker_than_the_admin_layer() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(&admin_dir.join("10-site.toml"), STRICT_ADMIN, 0o644);
        let Policy::Effective(_) = load(&admin_dir, &user_file, uid) else {
            panic!("the admin layer alone is effective");
        };
        // A user layer that parses but contradicts the defaults.
        write(&user_file, b"[pin]\ndigits = \"disallowed\"", 0o644);
        let policy = load(&admin_dir, &user_file, uid);
        assert_eq!(
            reason(policy.clone()),
            "merge: contradiction ClassConflict(digits)"
        );
        assert_eq!(policy.pin_rules().min_length, 12);
        assert_eq!(policy.methods_for("sudo").factors, 2);
        assert_eq!(policy.methods_for("login").factors, 1);
        for context in ["login", "unlock", "sudo", "session"] {
            assert_eq!(policy.methods_for(context).methods, vec!["pin".to_string()]);
        }
        let bank = policy.decision_for("bank.example");
        assert_eq!(bank.provider, RpProvider::Tpm);
        assert_eq!(bank.prompt, RpPrompt::Reverify);
        assert_eq!(bank.factors, 2);
        assert!(bank.require_second_credential);
        let other = policy.decision_for("other.example");
        assert_eq!(
            (other.provider, other.prompt, other.factors),
            (RpProvider::Tpm, RpPrompt::Reverify, 1)
        );
    }

    #[test]
    fn contradictory_admin_layers_leave_the_default_pin_only_state() {
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-a.toml"),
            b"[pin]\ndigits = \"required\"\nmin_length = 12",
            0o644,
        );
        write(
            &admin_dir.join("20-b.toml"),
            b"[pin]\ndigits = \"disallowed\"",
            0o644,
        );
        write(&user_file, b"[pin]\nmin_length = 8", 0o644);
        let policy = load(&admin_dir, &user_file, uid);
        assert_eq!(
            reason(policy.clone()),
            "merge: contradiction ClassConflict(digits)"
        );
        assert_eq!(policy.pin_rules().min_length, 6);
    }

    #[test]
    fn contradictory_admin_layers_are_not_blamed_on_the_user_layer() {
        // R-14, #356: with a user file present, a contradiction among the admin files was reported
        // as the user layer's fault.
        let (_tmp, admin_dir, user_file, uid) = setup();
        write(
            &admin_dir.join("10-a.toml"),
            b"[pin]\ndigits = \"required\"",
            0o644,
        );
        write(
            &admin_dir.join("20-b.toml"),
            b"[pin]\ndigits = \"disallowed\"",
            0o644,
        );
        write(&user_file, b"[pin]\nmin_length = 8", 0o644);
        let Policy::PinOnly(pin) = load(&admin_dir, &user_file, uid) else {
            panic!("expected the PIN-only state");
        };
        assert_eq!(pin.fault, Fault::AdminLayer);
    }
}
