//! The Agent's own TPM key, A (ADR-0029, decision 4): made once through the TPM provider, kept in
//! one file of the Agent's state, and made again when that file is gone or cannot be trusted.
//!
//! In plain words: a fingerprint or face match will open a user's root key only with a fresh
//! signature by a key that belongs to the Agent and lives in the TPM. This module gets that key. The
//! file holds A's two blobs, which only this TPM can open, and A's password, a random secret that
//! only the Agent's user can read (mode 0600, owned by the Agent's user). The password is never
//! logged, printed or put into an error.
//!
//! When A is made again ([`Origin::Made`]), every unlock index made with the old A is useless: its
//! policy names the old A, so the new one cannot close it. The unlock state manager (#502) then
//! treats every window as closed until the user's next PIN; such an index empties at the next
//! reboot. Nothing in the running Agent calls this module yet: #502 does.
//!
//! Fail closed: a file that is a link, not a regular file, owned by someone else, readable by
//! others, too large, or not exactly the format below is never used. It is replaced by a new A,
//! which is the safe direction: an A whose password may have been read can no longer sign for any
//! window made after it.
//!
//! C4 component: `unlockState` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use linuxhello_tpm_provider::client::ClientError;
use linuxhello_tpm_provider::wire::{Auth, Blobs, AUTH_BYTES};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

/// The version of the file format.
const VERSION: u32 = 1;

/// The largest file that is read: A's blobs are a few hundred bytes.
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// The Agent's key A: its blobs, and its password.
#[derive(Clone, PartialEq)]
pub struct AgentKey {
    /// A's public and wrapped private parts, which only this TPM can open.
    pub blobs: Blobs,
    /// A's password: 32 random bytes, wiped when dropped.
    password: Zeroizing<[u8; AUTH_BYTES]>,
}

impl AgentKey {
    /// A copy of A's password, for a request to the provider, wiped when dropped.
    pub fn password(&self) -> Auth {
        Zeroizing::new(*self.password)
    }
}

impl std::fmt::Debug for AgentKey {
    /// The sizes of the blobs, and never the password
    /// (`the_agent_key_password_never_appears_in_debug_output`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentKey")
            .field("public_bytes", &self.blobs.public.len())
            .field("private_bytes", &self.blobs.private.len())
            .field("password", &"<hidden>")
            .finish()
    }
}

/// Where the key [`AgentKeyStore::load_or_make`] returns comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// It was in the file: the same A as before (`a_restart_reuses_the_agent_key`).
    Kept,
    /// It was made now, because there was no file or the file could not be trusted. Every unlock
    /// index made before is useless and counts as closed until its user's next PIN.
    Made,
}

/// Why no key could be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentKeyError {
    /// The provider or the TPM did not make A.
    Tpm(ClientError),
    /// No random bytes could be read for the password.
    Random,
    /// The file could not be written; nothing was stored.
    Store,
}

/// The file that keeps A, owned by the Agent's user.
pub struct AgentKeyStore {
    /// The file's path, in the Agent's state directory.
    path: PathBuf,
    /// The uid that must own the file: the Agent's user.
    owner_uid: u32,
}

/// The file's text, as parsed. Any other key is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    /// [`VERSION`].
    version: u32,
    /// A's public blob, lower-case hex.
    public: String,
    /// A's private blob, lower-case hex.
    private: String,
    /// A's password, lower-case hex.
    password: String,
}

impl Drop for FileText {
    /// Wipes the password's text.
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl AgentKeyStore {
    /// The store of the file at `path`, which must be owned by `owner_uid`. Its directory is the
    /// caller's and must exist.
    pub fn new(path: impl Into<PathBuf>, owner_uid: u32) -> Self {
        Self {
            path: path.into(),
            owner_uid,
        }
    }

    /// A from the file, or a new A when there is no file or it cannot be trusted
    /// (`a_lost_agent_key_is_made_again`, `a_damaged_agent_key_file_is_replaced`,
    /// `a_link_at_the_agent_key_path_is_not_followed`). A new A gets 32 random bytes as its
    /// password (`each_agent_key_has_its_own_random_password`), is made by `make` (the provider's
    /// `make_agent_key`), and is saved in a file of mode 0600 before it is returned
    /// (`the_agent_key_password_is_in_a_file_only_the_agents_user_can_read`).
    ///
    /// # Errors
    ///
    /// [`AgentKeyError::Tpm`] when `make` fails, [`AgentKeyError::Random`] when no random bytes
    /// can be read, [`AgentKeyError::Store`] when the file cannot be written. In each case nothing
    /// is stored (`a_failed_make_stores_nothing`).
    pub fn load_or_make(
        &self,
        make: impl FnOnce(Auth) -> Result<Blobs, ClientError>,
    ) -> Result<(AgentKey, Origin), AgentKeyError> {
        if let Some(key) = self.load() {
            return Ok((key, Origin::Kept));
        }
        let password = random_password().ok_or(AgentKeyError::Random)?;
        let blobs = make(Zeroizing::new(*password)).map_err(AgentKeyError::Tpm)?;
        let key = AgentKey { blobs, password };
        self.save(&key).map_err(|_| AgentKeyError::Store)?;
        Ok((key, Origin::Made))
    }

    /// The key in the file, when there is one that can be trusted: a regular file, opened without
    /// following a link or waiting on a FIFO, owned by the Agent's user, unreadable by others, at
    /// most [`MAX_FILE_BYTES`], and exactly the format of [`FileText`] with non-empty blobs and a
    /// password of [`AUTH_BYTES`].
    fn load(&self) -> Option<AgentKey> {
        let file = crate::policy::load::open_regular(&self.path).ok()?;
        let meta = file.metadata().ok()?;
        if meta.uid() != self.owner_uid
            || meta.permissions().mode() & 0o077 != 0
            || meta.len() > MAX_FILE_BYTES
        {
            return None;
        }
        let mut text = Zeroizing::new(String::new());
        file.take(MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .ok()?;
        let parsed: FileText = toml::from_str(&text).ok()?;
        if parsed.version != VERSION {
            return None;
        }
        let public = unhex(&parsed.public)?;
        let private = unhex(&parsed.private)?;
        let password = Zeroizing::new(unhex(&parsed.password)?);
        let password: [u8; AUTH_BYTES] = password.as_slice().try_into().ok()?;
        if public.is_empty() || private.is_empty() {
            return None;
        }
        Some(AgentKey {
            blobs: Blobs { public, private },
            password: Zeroizing::new(password),
        })
    }

    /// Writes `key`: a new file next to the path with mode 0600, flushed, renamed over the path,
    /// and the directory flushed, so a crash leaves the old file or the new one. A link at the path
    /// is replaced, not followed.
    fn save(&self, key: &AgentKey) -> io::Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = Zeroizing::new(format!(
            "version = {VERSION}\npublic = \"{}\"\nprivate = \"{}\"\npassword = \"{}\"\n",
            hex(&key.blobs.public),
            hex(&key.blobs.private),
            Zeroizing::new(hex(&key.password[..])).as_str(),
        ));
        let temporary = dir.join(format!(".{name}.{}", std::process::id()));
        let result = write_new(&temporary, text.as_bytes())
            .and_then(|()| fs::rename(&temporary, &self.path))
            .and_then(|()| fs::File::open(dir)?.sync_all());
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

/// Writes `bytes` to a new file at `path`, mode 0600, and flushes it to the disk.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let _ = fs::remove_file(path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// 32 random bytes from the system, wiped when dropped; `None` if they cannot be read. They are
/// collected, not written over a fixed array, as the PIN salt is.
fn random_password() -> Option<Zeroizing<[u8; AUTH_BYTES]>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(AUTH_BYTES));
    fs::File::open("/dev/urandom")
        .ok()?
        .take(AUTH_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    let array: [u8; AUTH_BYTES] = bytes.as_slice().try_into().ok()?;
    Some(Zeroizing::new(array))
}

/// Lower-case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of lower-case hexadecimal `text`; `None` for anything else.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
