//! The list of a person's portable passkeys (ADR-0035, amendment of 2026-12-23; #710).
//!
//! In plain words: a browser asks which passkeys a security key has before the person has proved who
//! they are. Portable passkeys are in a file that only the person's PIN, or a fingerprint in the unlock
//! window, opens. So the Agent keeps a list of what is in that file and answers from the list, and it
//! renews the list when the file can be opened anyway, because the person has just typed their PIN.
//!
//! The list, `portable-passkeys.toml` next to the PIN record, holds for each passkey the SHA-256 of the
//! website's name and the credential ID, and the account name and the date, so that the person can pick
//! among several (#708). It has no key and no website name (`the_list_holds_no_key_and_no_website_name`).
//! It never decides that a signature is made. One that is damaged offers no portable passkey until it is
//! renewed (`a_damaged_list_offers_no_portable_passkey`); the file is never opened in its place.
//!
//! [`PortablePasskeys`] is the list, and [`Renewal`] renews it: the TPM gives back the password of the
//! file, and the KeePassXC bridge says what is in it. A renewal runs on a thread of its own, so nobody
//! waits for it to sign in (`a_slow_bridge_keeps_nobody_from_signing_in`). One that fails keeps the
//! earlier list: at a login the home directory may not be there yet.
//!
//! [`PasskeyFile`] signs with a portable passkey (#580): after the gesture the TPM gives back the
//! password, and the bridge looks in the file itself and signs. The Agent never sees the private key.
//! The password is wiped when the request is answered and the list renewed.
//!
//! C4 component: `dbusApi`, as for the back end that answers from the list.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use linuxhello_kpxc_bridge::client::ClientError as BridgeError;
use linuxhello_kpxc_bridge::wire::{Answer, Named, Operation, Refusal, Request, MAX_ANSWER};
use linuxhello_tpm_provider::client::TpmClient;
use linuxhello_tpm_provider::wire::{Auth, Blobs, Password, Unlock};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Gesture, TpmKeys};
use crate::methods::pin::enrol::PasskeyFiles;
use crate::pinrecord::{hex, read_trusted, replace_file, unhex, PinRecordStore, RecordError};
use crate::webauthn::{assertion_auth_data, rp_id_hash, FLAG_BE, FLAG_BS};

/// The version of the list's format. Version 1 had no account names; it is refused like any list that
/// cannot be trusted, and the next renewal replaces it.
const VERSION: u32 = 2;
/// The name of the list in the user's directory.
const FILE_NAME: &str = "portable-passkeys.toml";
/// The largest list that is read: what the bridge can answer, with two digits or, in a name, an escape of
/// six characters for each byte, and the words around them (`the_largest_list_of_the_bridge_fits`).
const MAX_FILE_BYTES: u64 = 8 * MAX_ANSWER as u64;

/// The list as TOML.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    /// The version of the format.
    version: u32,
    /// The passkeys.
    #[serde(default)]
    passkey: Vec<PasskeyText>,
}

/// One passkey of the list as TOML.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyText {
    /// The hash of the website's name, in hexadecimal.
    website: String,
    /// The credential ID, in hexadecimal.
    id: String,
    /// The account name.
    name: String,
    /// When the passkey was made, in seconds since the Unix epoch.
    created_at: u64,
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
            .passkey
            .into_iter()
            .map(|passkey| {
                Some(Named {
                    relying_party_hash: unhex(&passkey.website)?.try_into().ok()?,
                    credential_id: unhex(&passkey.id).filter(|id| !id.is_empty())?,
                    user_name: passkey.name,
                    created_at: passkey.created_at,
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
            passkey: passkeys
                .iter()
                .map(|named| PasskeyText {
                    website: hex(&named.relying_party_hash),
                    id: hex(&named.credential_id),
                    name: named.user_name.clone(),
                    // TOML has no larger number.
                    created_at: named.created_at.min(i64::MAX.unsigned_abs()),
                })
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
        let Some(password) = text(&password) else {
            return false;
        };
        self.renew(uid, sealed, password)
    }

    /// Renews the list of `uid` on a thread of its own with the `password` that `sealed` just gave back,
    /// after a portable passkey was used.
    fn start_with(self: &Arc<Self>, uid: u32, sealed: Blobs, password: Zeroizing<String>) {
        let this = Arc::clone(self);
        let _ = std::thread::Builder::new()
            .name("linuxhello-list".into())
            .spawn(move || this.renew(uid, sealed, password));
    }

    /// Asks what is in the file of `uid` and replaces the list with it.
    fn renew(&self, uid: u32, sealed: Blobs, password: Zeroizing<String>) -> bool {
        let Some(passkeys) = self.files.list(uid, password) else {
            return false;
        };
        // A reset or a new set-up in the meantime has another sealed password, or none.
        let unchanged = || self.records.load_sealed(uid) == Ok(Some(sealed));
        self.list.replace(uid, &passkeys, unchanged).is_ok()
    }
}

/// The password as the text the bridge takes; `None` when it is not text, which no set-up seals.
fn text(password: &Password) -> Option<Zeroizing<String>> {
    let text = std::str::from_utf8(password.as_bytes()).ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

/// What asks the KeePassXC bridge of a person for one thing: systemd's socket in production, a stand-in
/// in a test.
pub trait Bridge: Send + Sync {
    /// Asks the bridge of `uid`.
    ///
    /// # Errors
    ///
    /// [`BridgeError`]; a refusal of the bridge is one too.
    fn ask(&self, uid: u32, request: &Request) -> Result<Answer, BridgeError>;
}

/// A sign-in that one of the listed passkeys may answer.
pub struct SignIn<'a> {
    /// The website.
    pub rp_id: &'a str,
    /// The credential IDs that may sign, in the order they are tried.
    pub ids: &'a [Vec<u8>],
    /// The flags for the presence and the verification of the user.
    pub flags: u8,
    /// The hash of the browser's client data.
    pub client_data_hash: &'a [u8; 32],
}

/// A signature by a portable passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// Which passkey signed.
    pub credential_id: Vec<u8>,
    /// The authenticator data that was signed.
    pub auth_data: Vec<u8>,
    /// The signature, in the DER form that WebAuthn uses.
    pub signature: Vec<u8>,
    /// The website's number for the account; may be empty.
    pub user_id: Vec<u8>,
    /// The account name; may be empty.
    pub user_name: String,
}

/// A portable passkey to make.
pub struct NewPasskey<'a> {
    /// The website.
    pub rp_id: &'a str,
    /// The website's number for the account.
    pub user_id: &'a [u8],
    /// The account name; may be empty.
    pub user_name: &'a str,
}

/// A portable passkey that is now in the person's file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// The number under which the website will ask for it.
    pub credential_id: Vec<u8>,
    /// The public key, uncompressed SEC 1.
    pub public_key: [u8; 65],
}

/// Why no portable passkey signed, or none was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoSignature {
    /// The gesture did not open the person's keys: a wrong PIN, or a closed window.
    NotOpened,
    /// The gesture was right, and the file no longer holds the passkey.
    Gone,
    /// The TPM or the bridge did not do it. `opened` says whether the gesture is known to be right.
    Failed {
        /// Whether the TPM accepted the gesture before the failure.
        opened: bool,
    },
}

/// The portable passkeys of the Agent's users.
pub trait PortableKeys: Send + Sync {
    /// The passkeys of `uid` for a website, the newest first, from the list alone: the file is not opened.
    /// None when the list cannot be trusted.
    fn listed(&self, uid: u32, rp_id_hash: &[u8; 32]) -> Vec<Named>;

    /// Signs `sign_in` with the first of its passkeys that is in the file, opened with `gesture`.
    ///
    /// # Errors
    ///
    /// [`NoSignature`].
    fn sign(
        &self,
        uid: u32,
        gesture: &Gesture,
        sign_in: &SignIn<'_>,
    ) -> Result<Signed, NoSignature>;

    /// Whether `uid` has set up a passkey file. Nothing is opened: it may still turn out to be gone.
    fn has_file(&self, uid: u32) -> bool;

    /// Makes `new` in the file of `uid`, opened with `gesture`.
    ///
    /// # Errors
    ///
    /// [`NoSignature`]; the file is then unchanged.
    fn make(&self, uid: u32, gesture: &Gesture, new: &NewPasskey<'_>) -> Result<Made, NoSignature>;
}

/// The portable passkeys in the persons' passkey files, opened by the KeePassXC bridge.
pub struct PasskeyFile {
    /// The keys that open the sealed password.
    keys: Arc<TpmKeys>,
    /// The lists, the sealed passwords and what renews a list.
    renewal: Arc<Renewal>,
    /// The bridge.
    bridge: Arc<dyn Bridge>,
}

impl PasskeyFile {
    /// The files that `bridge` opens with the passwords that `keys` unseal.
    pub fn new(keys: Arc<TpmKeys>, renewal: Arc<Renewal>, bridge: Arc<dyn Bridge>) -> Self {
        Self {
            keys,
            renewal,
            bridge,
        }
    }
}

impl PortableKeys for PasskeyFile {
    fn listed(&self, uid: u32, rp_id_hash: &[u8; 32]) -> Vec<Named> {
        let mut passkeys = self.renewal.list.load(uid).unwrap_or_default();
        passkeys.retain(|named| &named.relying_party_hash == rp_id_hash);
        passkeys.sort_by_key(|named| std::cmp::Reverse(named.created_at));
        passkeys
    }

    /// The bridge is asked twice: which of the passkeys are there, with the flags the website expects,
    /// and then for the signature.
    fn sign(
        &self,
        uid: u32,
        gesture: &Gesture,
        sign_in: &SignIn<'_>,
    ) -> Result<Signed, NoSignature> {
        self.with_file(uid, gesture, |ask| {
            let answer = ask(Operation::List {
                relying_party: sign_in.rp_id.to_owned(),
            })?;
            let Answer::Listed(there) = answer else {
                return Err(NoSignature::Failed { opened: true });
            };
            let passkey = sign_in
                .ids
                .iter()
                .find_map(|id| there.iter().find(|passkey| &passkey.credential_id == id))
                .ok_or(NoSignature::Gone)?;
            // A website refuses a passkey whose flags differ from those at its creation.
            let eligible = if passkey.backup_eligible { FLAG_BE } else { 0 };
            let copied = if passkey.backup_state { FLAG_BS } else { 0 };
            let auth_data = assertion_auth_data(
                &rp_id_hash(sign_in.rp_id),
                sign_in.flags | eligible | copied,
            )
            .to_vec();
            let answer = ask(Operation::Sign {
                relying_party: sign_in.rp_id.to_owned(),
                credential_id: passkey.credential_id.clone(),
                authenticator_data: auth_data.clone(),
                client_data_hash: *sign_in.client_data_hash,
            })?;
            let Answer::Signed(signature) = answer else {
                return Err(NoSignature::Failed { opened: true });
            };
            Ok(Signed {
                credential_id: passkey.credential_id.clone(),
                auth_data,
                signature,
                user_id: passkey.user_handle.clone(),
                user_name: passkey.user_name.clone(),
            })
        })
    }

    fn has_file(&self, uid: u32) -> bool {
        matches!(self.renewal.records.load_sealed(uid), Ok(Some(_)))
    }

    fn make(&self, uid: u32, gesture: &Gesture, new: &NewPasskey<'_>) -> Result<Made, NoSignature> {
        self.with_file(uid, gesture, |ask| {
            let answer = ask(Operation::Create {
                relying_party: new.rp_id.to_owned(),
                user_handle: new.user_id.to_vec(),
                user_name: new.user_name.to_owned(),
            })?;
            match answer {
                Answer::Created {
                    credential_id,
                    public_key,
                } => Ok(Made {
                    credential_id,
                    public_key,
                }),
                _ => Err(NoSignature::Failed { opened: true }),
            }
        })
    }
}

impl PasskeyFile {
    /// Opens the sealed password of `uid` with `gesture` and runs `work`, which asks the bridge with it.
    /// The list is renewed afterwards, also when the work failed: a passkey may be gone.
    ///
    /// # Errors
    ///
    /// [`NoSignature`]: that of the gesture, or of `work`.
    fn with_file<T>(
        &self,
        uid: u32,
        gesture: &Gesture,
        work: impl FnOnce(&dyn Fn(Operation) -> Result<Answer, NoSignature>) -> Result<T, NoSignature>,
    ) -> Result<T, NoSignature> {
        let Ok(Some(sealed)) = self.renewal.records.load_sealed(uid) else {
            return Err(NoSignature::Failed { opened: false });
        };
        let password = match self.keys.unseal(uid, gesture, sealed.clone()) {
            Ok(Some(password)) => password,
            Ok(None) => return Err(NoSignature::NotOpened),
            Err(_) => return Err(NoSignature::Failed { opened: false }),
        };
        let password = text(&password).ok_or(NoSignature::Failed { opened: true })?;
        let done = work(&|operation| {
            let request = Request {
                password: password.clone(),
                operation,
            };
            self.bridge.ask(uid, &request).map_err(|error| match error {
                BridgeError::Refused(Refusal::NoSuchPasskey | Refusal::NoFile) => NoSignature::Gone,
                error => {
                    eprintln!("linuxhello-agent: the passkey file was not used: {error}");
                    NoSignature::Failed { opened: true }
                }
            })
        });
        self.renewal.start_with(uid, sealed, password);
        done
    }
}
