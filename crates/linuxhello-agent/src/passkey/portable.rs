//! The list of a person's portable passkeys (ADR-0035, amendment of 2026-12-23; #710).
//!
//! In plain words: a browser asks which passkeys a security key has before the person has proved who
//! they are. Portable passkeys are in a file that only the person's PIN, or a fingerprint in the unlock
//! window, opens. So the Agent keeps a list of what is in that file and answers from the list, and it
//! renews the list when the file can be opened anyway, because the person has just typed their PIN.
//!
//! The list, `portable-passkeys.toml` next to the PIN record, holds for each passkey the SHA-256 of the
//! website's name and the credential ID. It has no key and no name (`the_list_holds_no_key_and_no_name`).
//! It never decides that a signature is made. One that is damaged offers no portable passkey until it is
//! renewed (`a_damaged_list_offers_no_portable_passkey`); the file is never opened in its place.
//!
//! [`PortablePasskeys`] is the list, and [`Renewal`] renews it: the TPM gives back the password of the
//! file, and the KeePassXC bridge says what is in it. A renewal runs on a thread of its own, so nobody
//! waits for it to sign in (`a_slow_bridge_keeps_nobody_from_signing_in`). One that fails keeps the
//! earlier list: at a login the home directory may not be there yet.
//!
//! C4 component: `dbusApi`, as for the back end that will answer from the list (#580).

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use linuxhello_kpxc_bridge::wire::{Named, MAX_ANSWER};
use linuxhello_tpm_provider::client::TpmClient;
use linuxhello_tpm_provider::wire::{Auth, Blobs, Unlock};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::methods::pin::enrol::PasskeyFiles;
use crate::pinrecord::{hex, read_trusted, replace_file, unhex, PinRecordStore, RecordError};

/// The version of the list's format.
const VERSION: u32 = 1;
/// The name of the list in the user's directory.
const FILE_NAME: &str = "portable-passkeys.toml";
/// The largest list that is read: what the bridge can answer, with two digits for each byte and the
/// punctuation around them.
const MAX_FILE_BYTES: u64 = 4 * MAX_ANSWER as u64;

/// The list as TOML: for each passkey the hash of its website and its credential ID, in hexadecimal.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    /// The version of the format.
    version: u32,
    /// The passkeys, each as hash and credential ID.
    passkeys: Vec<(String, String)>,
}

/// The lists of the portable passkeys, one file per person.
pub struct PortablePasskeys {
    /// The directory that holds a directory per user.
    root: PathBuf,
    /// The user id that must own the files: the Agent's own.
    owner_uid: u32,
    /// Held while a list is written or deleted, so that a renewal that was under way does not bring back
    /// what a reset has just deleted.
    writing: Mutex<()>,
}

impl PortablePasskeys {
    /// The lists under `root`, whose files must be owned by `owner_uid`.
    pub fn new(root: impl Into<PathBuf>, owner_uid: u32) -> Self {
        Self {
            root: root.into(),
            owner_uid,
            writing: Mutex::new(()),
        }
    }

    /// The path of the list of `uid`.
    pub fn path(&self, uid: u32) -> PathBuf {
        self.root.join(uid.to_string()).join(FILE_NAME)
    }

    /// The portable passkeys of `uid`; none when there is no list.
    ///
    /// # Errors
    ///
    /// [`RecordError::Untrusted`] when the list exists and cannot be trusted or read. The caller then
    /// offers no portable passkey.
    pub fn load(&self, uid: u32) -> Result<Vec<Named>, RecordError> {
        let Some((text, _)) = read_trusted(&self.path(uid), self.owner_uid, MAX_FILE_BYTES)? else {
            return Ok(Vec::new());
        };
        let parsed: FileText = toml::from_str(&text).map_err(|_| RecordError::Untrusted)?;
        if parsed.version != VERSION {
            return Err(RecordError::Untrusted);
        }
        parsed
            .passkeys
            .iter()
            .map(|(hash, id)| {
                Some(Named {
                    relying_party_hash: unhex(hash)?.try_into().ok()?,
                    credential_id: unhex(id).filter(|id| !id.is_empty())?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(RecordError::Untrusted)
    }

    /// Replaces the whole list of `uid` with `passkeys`, unless `still_wanted` says no once nothing else
    /// can write it.
    ///
    /// # Errors
    ///
    /// The I/O error that stopped the write; the earlier list is then still there.
    pub fn replace(
        &self,
        uid: u32,
        passkeys: &[Named],
        still_wanted: impl FnOnce() -> bool,
    ) -> io::Result<()> {
        let text = toml::to_string(&FileText {
            version: VERSION,
            passkeys: passkeys
                .iter()
                .map(|named| (hex(&named.relying_party_hash), hex(&named.credential_id)))
                .collect(),
        })
        .map_err(io::Error::other)?;
        let _one = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        if !still_wanted() {
            return Ok(());
        }
        let directory = self.root.join(uid.to_string());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        replace_file(&directory, &self.path(uid), FILE_NAME, text.as_bytes())
    }

    /// Runs `before`, which deletes what the list was made with, and then deletes the list of `uid`. A
    /// list that is not there is not an error.
    ///
    /// # Errors
    ///
    /// The I/O error of `before`, or the one that stopped the deletion.
    pub fn delete_after(
        &self,
        uid: u32,
        before: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let _one = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        before()?;
        match fs::remove_file(self.path(uid)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// What renews the lists: the sealed passwords, the TPM that opens them, and the bridge that opens the
/// files.
pub struct Renewal {
    /// The lists.
    pub list: Arc<PortablePasskeys>,
    /// The store with the sealed passwords.
    records: PinRecordStore,
    /// The TPM provider.
    client: TpmClient,
    /// The KeePassXC bridge.
    files: Arc<dyn PasskeyFiles>,
}

impl Renewal {
    /// A renewal of `list` with the sealed passwords in `records`, the provider at `socket` and `files`.
    pub fn new(
        list: Arc<PortablePasskeys>,
        records: PinRecordStore,
        socket: impl Into<PathBuf>,
        files: Arc<dyn PasskeyFiles>,
    ) -> Self {
        Self {
            list,
            records,
            client: TpmClient::new(socket),
            files,
        }
    }

    /// Renews the list of `uid` on a thread of its own, with the root key `root` that `auth` opens: the
    /// stretched PIN, which the TPM has just accepted.
    pub fn start(self: &Arc<Self>, uid: u32, root: Blobs, unlock: Option<Unlock>, auth: Auth) {
        let this = Arc::clone(self);
        // Without a thread the earlier list stays, as after any other failure.
        let _ = std::thread::Builder::new()
            .name("linuxhello-list".into())
            .spawn(move || this.run(uid, root, unlock, auth));
    }

    /// Renews the list of `uid` and says whether it did. A person who has set up no passkey file has no
    /// sealed password, and nothing is asked.
    pub fn run(&self, uid: u32, root: Blobs, unlock: Option<Unlock>, auth: Auth) -> bool {
        let Ok(Some(sealed)) = self.records.load_sealed(uid) else {
            return false;
        };
        let Ok(Some(password)) = self
            .client
            .unseal_password(root, unlock, auth, sealed.clone())
        else {
            return false;
        };
        let Ok(password) = std::str::from_utf8(password.as_bytes()) else {
            return false;
        };
        let Some(passkeys) = self.files.list(uid, Zeroizing::new(password.to_owned())) else {
            return false;
        };
        // A reset or a new set-up in the meantime has another sealed password, or none.
        let unchanged = || self.records.load_sealed(uid) == Ok(Some(sealed));
        self.list.replace(uid, &passkeys, unchanged).is_ok()
    }
}
