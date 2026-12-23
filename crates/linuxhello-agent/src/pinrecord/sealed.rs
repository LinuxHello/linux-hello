//! The sealed password of the person's passkey file, next to the PIN record (ADR-0035, amendment of
//! 2026-12-22, part 3; #701).
//!
//! The passkey file is a database of the password manager KeePassXC that holds the person's portable
//! passkeys and has a password of its own. The TPM seals that password under the person's root key, and
//! this file, `passkey-file.toml`, keeps what the TPM gives back: two blobs that only this TPM opens,
//! and only with the PIN or in the unlock window. A PIN change keeps the root key, so it keeps this
//! file; a reset deletes it, and never the person's passkey file.
//!
//! It is trusted by the rules of the PIN record: a file that others can read, that belongs to someone
//! else or that is not in this format is refused, and never replaced by a default.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use linuxhello_tpm_provider::wire::Blobs;
use serde::{Deserialize, Serialize};

use super::{hex, read_trusted, replace_file, unhex, PinRecordStore, RecordError, MAX_FILE_BYTES};

/// The version of this file's format.
const VERSION: u32 = 1;
/// The name of the file in the user's directory.
const FILE_NAME: &str = "passkey-file.toml";

/// The file as TOML: the blobs as hexadecimal text.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    /// The version of the format.
    version: u32,
    /// The public blob of the sealed password.
    public: String,
    /// The private blob of the sealed password, which only the TPM opens.
    private: String,
}

impl PinRecordStore {
    /// The path of the sealed password of `uid`.
    pub fn sealed_path(&self, uid: u32) -> PathBuf {
        self.root.join(uid.to_string()).join(FILE_NAME)
    }

    /// The sealed password of `uid`: `None` when the person has set up no passkey file.
    ///
    /// # Errors
    ///
    /// [`RecordError::Untrusted`] when the file exists and cannot be trusted or read.
    pub fn load_sealed(&self, uid: u32) -> Result<Option<Blobs>, RecordError> {
        let Some((text, _)) = read_trusted(&self.sealed_path(uid), self.owner_uid, MAX_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let parsed: FileText = toml::from_str(&text).map_err(|_| RecordError::Untrusted)?;
        let blob = |text: &str| unhex(text).filter(|bytes| !bytes.is_empty());
        match (parsed.version, blob(&parsed.public), blob(&parsed.private)) {
            (VERSION, Some(public), Some(private)) => Ok(Some(Blobs { public, private })),
            _ => Err(RecordError::Untrusted),
        }
    }

    /// Writes the sealed password of `uid`, mode 0600, in place of an earlier one.
    ///
    /// # Errors
    ///
    /// The I/O error that stopped the write; an earlier copy is then still there, unchanged.
    pub fn save_sealed(&self, uid: u32, sealed: &Blobs) -> io::Result<()> {
        let path = self.sealed_path(uid);
        let directory = self.root.join(uid.to_string());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        let text = toml::to_string(&FileText {
            version: VERSION,
            public: hex(&sealed.public),
            private: hex(&sealed.private),
        })
        .map_err(io::Error::other)?;
        replace_file(&directory, &path, FILE_NAME, text.as_bytes())
    }

    /// Deletes the sealed password of `uid`; one that is not there is not an error.
    ///
    /// # Errors
    ///
    /// The I/O error that stopped the deletion.
    pub fn delete_sealed(&self, uid: u32) -> io::Result<()> {
        match fs::remove_file(self.sealed_path(uid)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}
