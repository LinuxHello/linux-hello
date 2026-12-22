//! The Credential Index: the Agent's record of each user's resident passkeys (#588; ADR-0033,
//! decision 5; spike 0120, "Credential Index (requirements)").
//!
//! In plain words: a resident (discoverable) passkey is one a site can use without first naming
//! it, so the authenticator must remember it. A non-resident passkey needs no memory: its
//! credential ID is the provider's wrapped key itself. For a resident one the Agent keeps a record
//! here and gives the site a random handle instead, which carries no key material.
//!
//! - One file per user, `<root>/<uid>/credentials.toml`, next to the PIN record. It is owned by
//!   the Agent, mode 0600, and replaced whole by a rename. A file the Agent did not write, or one
//!   others can change, makes every call for that user fail (`IndexError::Untrusted`): a
//!   resident passkey is then refused, never served from elsewhere (invariant 3).
//! - A record for the same relying party and user id replaces the earlier one.
//! - At most [`MAX_RECORDS`] records per user.
//!
//! C4 component: `credStore` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)). The model says `index.json`; the file is
//! `credentials.toml` (#588 notes the drift).

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Mutex;

use linuxhello_tpm_provider::wire::Blobs;
use serde::{Deserialize, Serialize};

use crate::pinrecord::{hex, replace_file, unhex};

/// The most resident passkeys one user may have.
pub const MAX_RECORDS: usize = 128;
/// The first byte of a resident credential ID. Version 1 is the self-contained ID of
/// `webauthn::encode_credential_id`, so the two kinds cannot be confused.
pub const RESIDENT_ID_VERSION: u8 = 2;
/// The length of a resident credential ID: the version byte and the 16-byte handle.
pub const RESIDENT_ID_BYTES: usize = 17;

/// The index file in each user's directory.
const FILE_NAME: &str = "credentials.toml";
/// The version of the file format.
const VERSION: u32 = 1;
/// The largest index file read: [`MAX_RECORDS`] records with room to spare.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// One resident passkey.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Random; the credential ID is [`resident_id`] of it.
    pub handle: [u8; 16],
    /// The relying party id.
    pub rp_id: String,
    /// SHA-256 of the relying party id.
    pub rp_id_hash: [u8; 32],
    /// The user handle the relying party chose.
    pub user_id: Vec<u8>,
    /// The account name the relying party gave, if any.
    pub user_name: Option<String>,
    /// The display name the relying party gave, if any.
    pub user_display_name: Option<String>,
    /// The provider that holds the key: `tpm`.
    pub provider: String,
    /// When the passkey was made, in Unix seconds.
    pub created_at: u64,
    /// The user's site key, wrapped by the TPM.
    pub site_key: Blobs,
    /// The passkey key, wrapped by the TPM.
    pub key: Blobs,
}

/// Why the index could not be used.
#[derive(Debug, PartialEq, Eq)]
pub enum IndexError {
    /// The file exists and cannot be trusted or read.
    Untrusted,
    /// The user already has [`MAX_RECORDS`] records.
    Full,
    /// The new file could not be written; the old one is unchanged.
    Write,
}

/// The credential ID of a resident passkey: [`RESIDENT_ID_VERSION`], then the handle.
pub fn resident_id(handle: &[u8; 16]) -> Vec<u8> {
    let mut id = Vec::with_capacity(RESIDENT_ID_BYTES);
    id.push(RESIDENT_ID_VERSION);
    id.extend_from_slice(handle);
    id
}

/// The handle in a resident credential ID, or `None` for any other ID.
pub fn handle_of(credential_id: &[u8]) -> Option<[u8; 16]> {
    match credential_id.split_first() {
        Some((&RESIDENT_ID_VERSION, handle)) => handle.try_into().ok(),
        _ => None,
    }
}

/// A new random handle, from the kernel's generator.
///
/// # Errors
///
/// The I/O error from reading `/dev/urandom`.
pub fn new_handle() -> io::Result<[u8; 16]> {
    let mut handle = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut handle)?;
    Ok(handle)
}

/// The users' Credential Indexes.
pub struct CredentialIndex {
    /// The directory that holds a directory per user (the user policy store's root).
    root: PathBuf,
    /// The user id that must own the files: the Agent's own.
    owner_uid: u32,
    /// Makes each read, change and write of a `put` one step.
    writing: Mutex<()>,
}

impl CredentialIndex {
    /// The indexes under `root`, whose files must be owned by `owner_uid`.
    pub fn new(root: impl Into<PathBuf>, owner_uid: u32) -> Self {
        Self {
            root: root.into(),
            owner_uid,
            writing: Mutex::new(()),
        }
    }

    /// The path of the index of `uid`.
    pub fn path(&self, uid: u32) -> PathBuf {
        self.root.join(uid.to_string()).join(FILE_NAME)
    }

    /// Adds `record`, replacing one for the same relying party and user id.
    ///
    /// # Errors
    ///
    /// [`IndexError::Untrusted`] for an index that cannot be trusted, [`IndexError::Full`] when the
    /// record would be the user's `MAX_RECORDS + 1`th, [`IndexError::Write`] when the file could
    /// not be written.
    pub fn put(&self, uid: u32, record: Record) -> Result<(), IndexError> {
        let _one = self
            .writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut records = self.load(uid)?;
        let before = records.len();
        records.retain(|r| !(r.rp_id_hash == record.rp_id_hash && r.user_id == record.user_id));
        if records.len() == before && records.len() >= MAX_RECORDS {
            return Err(IndexError::Full);
        }
        records.push(record);
        self.save(uid, &records).map_err(|_| IndexError::Write)
    }

    /// The records of `uid` for the relying party `rp_id_hash`, newest first.
    ///
    /// # Errors
    ///
    /// [`IndexError::Untrusted`] for an index that cannot be trusted.
    pub fn for_rp(&self, uid: u32, rp_id_hash: &[u8; 32]) -> Result<Vec<Record>, IndexError> {
        let mut records: Vec<Record> = self
            .load(uid)?
            .into_iter()
            .filter(|r| &r.rp_id_hash == rp_id_hash)
            .collect();
        // Stable: of two made in the same second, the one written later comes first.
        records.reverse();
        records.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        Ok(records)
    }

    /// The record of `uid` that `credential_id` names, if it is a resident ID the index holds.
    ///
    /// # Errors
    ///
    /// [`IndexError::Untrusted`] for an index that cannot be trusted.
    pub fn by_id(&self, uid: u32, credential_id: &[u8]) -> Result<Option<Record>, IndexError> {
        let Some(handle) = handle_of(credential_id) else {
            return Ok(None);
        };
        Ok(self.load(uid)?.into_iter().find(|r| r.handle == handle))
    }

    /// The relying party ids of the resident passkeys of `uid` that the TPM holds, sorted, each
    /// once: what a cleared TPM takes away (#157).
    ///
    /// # Errors
    ///
    /// [`IndexError::Untrusted`] for an index that cannot be trusted.
    pub fn tpm_rp_ids(&self, uid: u32) -> Result<Vec<String>, IndexError> {
        let mut ids: Vec<String> = self
            .load(uid)?
            .into_iter()
            .filter(|r| r.provider == "tpm")
            .map(|r| r.rp_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }

    /// Deletes the index of `uid`, and with it the only copy of the wrapped keys of the user's
    /// resident passkeys (step 1 of the reset of ADR-0027, point 5). The file is not read, so an
    /// index that cannot be trusted is deleted too; a link is removed, not followed. An index that
    /// is not there is not an error, so a second reset finishes one that stopped half way.
    ///
    /// # Errors
    ///
    /// The I/O error that stopped the deletion.
    pub fn delete(&self, uid: u32) -> io::Result<()> {
        let _one = self
            .writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match fs::remove_file(self.path(uid)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Every record of `uid`, in the order written; none when there is no file.
    fn load(&self, uid: u32) -> Result<Vec<Record>, IndexError> {
        let path = self.path(uid);
        // Checked on the open file, which is neither a followed link nor a FIFO waited on
        // (R-27, #369).
        let file = match crate::policy::load::open_regular(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(IndexError::Untrusted),
        };
        let meta = file.metadata().map_err(|_| IndexError::Untrusted)?;
        let trusted = meta.uid() == self.owner_uid
            && meta.permissions().mode() & 0o077 == 0
            && meta.len() <= MAX_FILE_BYTES;
        if !trusted {
            return Err(IndexError::Untrusted);
        }
        let mut text = String::new();
        io::Read::read_to_string(&mut io::Read::take(file, MAX_FILE_BYTES + 1), &mut text)
            .map_err(|_| IndexError::Untrusted)?;
        let parsed: FileText = toml::from_str(&text).map_err(|_| IndexError::Untrusted)?;
        if parsed.version != VERSION || parsed.credential.len() > MAX_RECORDS {
            return Err(IndexError::Untrusted);
        }
        parsed
            .credential
            .into_iter()
            .map(RecordText::parse)
            .collect::<Option<Vec<_>>>()
            .ok_or(IndexError::Untrusted)
    }

    /// Replaces the index of `uid` with `records`.
    fn save(&self, uid: u32, records: &[Record]) -> io::Result<()> {
        let path = self.path(uid);
        let dir = path.parent().expect("an index has a directory");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let text = toml::to_string(&FileText {
            version: VERSION,
            credential: records.iter().map(RecordText::from).collect(),
        })
        .map_err(io::Error::other)?;
        replace_file(dir, &path, FILE_NAME, text.as_bytes())
    }
}

/// The index file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileText {
    /// The version of the format.
    version: u32,
    /// The records, in the order written.
    #[serde(default)]
    credential: Vec<RecordText>,
}

/// One record in the file; bytes in hexadecimal.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordText {
    /// The handle.
    handle: String,
    /// The relying party id.
    rp_id: String,
    /// SHA-256 of the relying party id.
    rp_id_hash: String,
    /// The user handle.
    user_id: String,
    /// The account name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_name: Option<String>,
    /// The display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_display_name: Option<String>,
    /// The provider.
    provider: String,
    /// When the passkey was made, in Unix seconds.
    created_at: u64,
    /// The site key's public blob.
    site_key_public: String,
    /// The site key's private blob.
    site_key_private: String,
    /// The passkey key's public blob.
    key_public: String,
    /// The passkey key's private blob.
    key_private: String,
}

impl RecordText {
    /// The record, or `None` when a field does not decode.
    fn parse(self) -> Option<Record> {
        Some(Record {
            handle: unhex(&self.handle)?.try_into().ok()?,
            rp_id: self.rp_id,
            rp_id_hash: unhex(&self.rp_id_hash)?.try_into().ok()?,
            user_id: unhex(&self.user_id)?,
            user_name: self.user_name,
            user_display_name: self.user_display_name,
            provider: self.provider,
            created_at: self.created_at,
            site_key: Blobs {
                public: unhex(&self.site_key_public)?,
                private: unhex(&self.site_key_private)?,
            },
            key: Blobs {
                public: unhex(&self.key_public)?,
                private: unhex(&self.key_private)?,
            },
        })
    }
}

impl From<&Record> for RecordText {
    fn from(r: &Record) -> Self {
        Self {
            handle: hex(&r.handle),
            rp_id: r.rp_id.clone(),
            rp_id_hash: hex(&r.rp_id_hash),
            user_id: hex(&r.user_id),
            user_name: r.user_name.clone(),
            user_display_name: r.user_display_name.clone(),
            provider: r.provider.clone(),
            created_at: r.created_at,
            site_key_public: hex(&r.site_key.public),
            site_key_private: hex(&r.site_key.private),
            key_public: hex(&r.key.public),
            key_private: hex(&r.key.private),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webauthn::{decode_credential_id, rp_id_hash};

    fn index(dir: &tempfile::TempDir) -> CredentialIndex {
        CredentialIndex::new(dir.path(), rustix::process::getuid().as_raw())
    }

    fn record(rp: &str, user: u8, handle: u8, created_at: u64) -> Record {
        Record {
            handle: [handle; 16],
            rp_id: rp.into(),
            rp_id_hash: rp_id_hash(rp),
            user_id: vec![user; 8],
            user_name: Some(format!("user{user}")),
            user_display_name: None,
            provider: "tpm".into(),
            created_at,
            site_key: Blobs {
                public: vec![1; 20],
                private: vec![2; 30],
            },
            key: Blobs {
                public: vec![handle; 20],
                private: vec![4; 30],
            },
        }
    }

    #[test]
    fn a_record_for_the_same_rp_and_user_replaces_the_earlier_one() {
        let dir = tempfile::tempdir().unwrap();
        let index = index(&dir);
        index.put(1000, record("github.com", 1, 1, 10)).unwrap();
        index.put(1000, record("github.com", 2, 2, 11)).unwrap();
        index.put(1000, record("github.com", 1, 3, 12)).unwrap();
        let found = index.for_rp(1000, &rp_id_hash("github.com")).unwrap();
        let handles: Vec<u8> = found.iter().map(|r| r.handle[0]).collect();
        assert_eq!(handles, [3, 2]);
        assert_eq!(index.by_id(1000, &resident_id(&[1; 16])).unwrap(), None);
        assert_eq!(
            index.by_id(1000, &resident_id(&[3; 16])).unwrap(),
            Some(record("github.com", 1, 3, 12))
        );
    }

    #[test]
    fn for_rp_returns_newest_first_and_only_that_rp() {
        let dir = tempfile::tempdir().unwrap();
        let index = index(&dir);
        index.put(1000, record("github.com", 1, 1, 10)).unwrap();
        index.put(1000, record("example.com", 1, 2, 30)).unwrap();
        index.put(1000, record("github.com", 2, 3, 20)).unwrap();
        index.put(1001, record("github.com", 3, 4, 40)).unwrap();
        let found = index.for_rp(1000, &rp_id_hash("github.com")).unwrap();
        let handles: Vec<u8> = found.iter().map(|r| r.handle[0]).collect();
        assert_eq!(handles, [3, 1]);
        assert!(index
            .for_rp(1002, &rp_id_hash("github.com"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_129th_record_is_refused_unless_it_replaces_one() {
        let dir = tempfile::tempdir().unwrap();
        let index = index(&dir);
        for n in 0..MAX_RECORDS {
            let mut r = record("github.com", 0, 0, 1);
            r.user_id = (n as u32).to_be_bytes().to_vec();
            index.put(1000, r).unwrap();
        }
        let mut extra = record("github.com", 0, 0, 2);
        extra.user_id = 9999_u32.to_be_bytes().to_vec();
        assert_eq!(index.put(1000, extra), Err(IndexError::Full));
        let mut again = record("github.com", 0, 7, 3);
        again.user_id = 5_u32.to_be_bytes().to_vec();
        assert_eq!(index.put(1000, again), Ok(()));
        assert_eq!(
            index.for_rp(1000, &rp_id_hash("github.com")).unwrap().len(),
            MAX_RECORDS
        );
    }

    #[test]
    fn a_file_not_owned_by_the_agent_or_writable_by_others_is_untrusted() {
        let dir = tempfile::tempdir().unwrap();
        let index = index(&dir);
        index.put(1000, record("github.com", 1, 1, 10)).unwrap();
        let path = index.path(1000);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).unwrap();
        let hash = rp_id_hash("github.com");
        assert_eq!(index.for_rp(1000, &hash), Err(IndexError::Untrusted));
        assert_eq!(
            index.put(1000, record("github.com", 2, 2, 11)),
            Err(IndexError::Untrusted)
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        // Owned by another uid than the one the index trusts.
        let other = CredentialIndex::new(dir.path(), rustix::process::getuid().as_raw() + 1);
        assert_eq!(other.for_rp(1000, &hash), Err(IndexError::Untrusted));
        // A file that does not parse.
        fs::write(&path, "version = 1\n[[credential]]\nhandle = \"zz\"\n").unwrap();
        assert_eq!(index.for_rp(1000, &hash), Err(IndexError::Untrusted));
    }

    #[test]
    fn tpm_rp_ids_names_each_website_once_and_only_those_the_tpm_holds() {
        let dir = tempfile::tempdir().unwrap();
        let index = index(&dir);
        index.put(1000, record("github.com", 1, 1, 10)).unwrap();
        index.put(1000, record("github.com", 2, 2, 11)).unwrap();
        index.put(1000, record("bank.example", 1, 3, 12)).unwrap();
        let mut elsewhere = record("portable.example", 1, 4, 13);
        elsewhere.provider = "keepassxc".into();
        index.put(1000, elsewhere).unwrap();
        assert_eq!(
            index.tpm_rp_ids(1000).unwrap(),
            ["bank.example", "github.com"]
        );
        assert!(index.tpm_rp_ids(1001).unwrap().is_empty());
        fs::write(index.path(1000), "not an index").unwrap();
        assert_eq!(index.tpm_rp_ids(1000), Err(IndexError::Untrusted));
    }

    #[test]
    fn delete_removes_only_that_users_index_even_a_damaged_one_and_is_safe_to_repeat() {
        let dir = tempfile::tempdir().unwrap();
        let index = index(&dir);
        index.put(1000, record("github.com", 1, 1, 10)).unwrap();
        index.put(1001, record("github.com", 1, 2, 10)).unwrap();
        fs::write(index.path(1000), "not an index").unwrap();
        index.delete(1000).unwrap();
        assert!(!index.path(1000).exists());
        index.delete(1000).unwrap();
        index.delete(1002).unwrap();
        let hash = rp_id_hash("github.com");
        assert_eq!(index.for_rp(1001, &hash).unwrap().len(), 1);
    }

    #[test]
    fn a_resident_id_is_17_bytes_and_carries_no_blob() {
        let handle = [0xAB; 16];
        let id = resident_id(&handle);
        assert_eq!(id.len(), RESIDENT_ID_BYTES);
        assert_eq!(id[0], RESIDENT_ID_VERSION);
        assert_eq!(&id[1..], &handle);
        assert_eq!(handle_of(&id), Some(handle));
        assert_eq!(decode_credential_id(&id), None);
        assert_eq!(handle_of(&id[..16]), None);
        let mut v1 = id.clone();
        v1[0] = 1;
        assert_eq!(handle_of(&v1), None);
        assert_ne!(new_handle().unwrap(), new_handle().unwrap());
    }
}
