//! The record of a user's PIN root key: what the Agent keeps so that a PIN can be checked
//! (ADR-0021, decision 2 and its amendment of 2026-11-19).
//!
//! In plain words: to check a PIN the Agent needs three things that are not secret: the salt that
//! was mixed into the user's PIN, the cost settings the PIN was stretched with, and the two blobs of
//! the user's root key that only the TPM can open. This module keeps them in one small file per
//! user, `pin-root.toml` in the user's directory of the Agent's state, mode 0600, owned by the
//! Agent's user.
//!
//! Besides these it keeps a short history: fingerprints of the PINs that were replaced, so that a
//! change cannot go back to a former PIN (ADR-0021, amendment of 2026-11-20). An entry is a keyed
//! hash, made in the TPM with the user's history key, of the PIN stretched under a history salt
//! that is never a root key's (amendment of 2026-12-04), so it opens nothing and a copy of the file
//! cannot be tested without this TPM. Entries of the earlier form, the stretched PIN alone under a
//! salt of its own, are still read; the next change checks them once more and drops them.
//!
//! A record made while the Agent's TPM key was there also keeps the user's unlock index
//! (ADR-0029): the TPM's own one-byte record that the PIN was entered since the last start, which
//! lets a fingerprint or face match open the root key until the session locks. With it the record
//! keeps the public half of the Agent key the index was made with, because only that key can close
//! the index again. A record without an index works with the PIN only.
//!
//! The record also keeps when the PIN was set, so that a policy can ask for it to be changed after a
//! number of days (ADR-0021, amendment of 2026-11-21).
//!
//! Fail closed: a missing file means the user has no PIN yet; a file that exists and cannot be
//! trusted (not a regular file, readable by others, owned by someone else, too large, not TOML, a
//! version or a salt that is not ours, stretching parameters outside the accepted range) is
//! refused, and is never replaced by an empty or a default record. A save writes a new file next to
//! the old one and renames it over, so a crash leaves the old record or the new one.
//!
//! C4 component: `pinManager` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use linuxhello_tpm_provider::wire::{Blobs, Unlock};
use serde::{Deserialize, Serialize};

use crate::pinkdf::{Params, SALT_BYTES};

mod sealed;

/// The version of this record format and of the stretching scheme it says was used. Version 2
/// stretches the PIN with the user's uid (`pinkdf`, R-19, #449). A record of version 1 is refused
/// like any record that cannot be trusted: its PIN was stretched without the uid, so it may be
/// another user's record copied here. Nothing was released with version 1, so no migration is made;
/// such a user's PIN is set again after `linuxhello-ctl purge --user`.
pub const VERSION: u32 = 2;

/// The name of the file in a user's directory.
const FILE_NAME: &str = "pin-root.toml";

/// The largest record that is read, in bytes. A larger file is not trusted.
const MAX_FILE_BYTES: u64 = 16 * 1024;

/// The most earlier PINs a record remembers, whatever the policy says (ADR-0021, amendment of
/// 2026-11-20, point 3).
pub const MAX_HISTORY: usize = 24;

/// The number of days before expiry that the Agent starts reminding the user.
pub const EXPIRY_REMINDER_DAYS: u64 = 14;

/// The result of checking a PIN's expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    /// The PIN is current.
    Current,
    /// The PIN is still valid, but will expire in `days_left` days.
    ExpiresSoon {
        /// The number of days remaining.
        days_left: u64,
    },
    /// The PIN has expired.
    Expired,
}

/// A fingerprint of a PIN that was replaced: the Argon2id result of the PIN under a salt of its
/// own, never the salt of a root key, so it is not the authorisation value of any key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The cost the fingerprint was made with.
    pub params: Params,
    /// The random salt of this entry.
    pub salt: [u8; SALT_BYTES],
    /// The 32 bytes of the stretching.
    pub hash: [u8; 32],
}

/// The PIN history kept as keyed hashes made by the TPM (ADR-0021, amendment of 2026-12-04): the
/// history key, the salt and cost a former PIN is stretched with before the TPM hashes it, and the
/// hashes. All of it is there or none is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyedHistory {
    /// The cost the former PINs are stretched with; fixed when the history key is made, so that
    /// every entry is comparable.
    pub params: Params,
    /// The history salt: never the salt of a root key.
    pub salt: [u8; SALT_BYTES],
    /// The blobs of the history key, a child of the root key that only this TPM can open.
    pub key: Blobs,
    /// The keyed hashes of the replaced PINs, newest first; at most [`MAX_HISTORY`].
    pub entries: Vec<[u8; 32]>,
}

/// A user's unlock index (ADR-0029) and the Agent key it was made with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockRecord {
    /// The index, its PIN-proof key K and the digests of its policy branches and of the root key's
    /// match branch.
    pub unlock: Unlock,
    /// The public blob of the Agent key A the index was made with. Only that A can close the index,
    /// so the window is opened only while the Agent's current A has this public blob
    /// (`an_index_made_with_an_earlier_agent_key_is_never_opened`).
    pub agent_public: Vec<u8>,
}

/// What a user's PIN root key needs to be used again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRecord {
    /// The cost the PIN was stretched with.
    pub params: Params,
    /// The salt that was mixed into the stretching.
    pub salt: [u8; SALT_BYTES],
    /// The blobs of the root key.
    pub blobs: Blobs,
    /// The Unix time of the last `SetPin` or `ChangePin`.
    pub changed_at: u64,
    /// Fingerprints of the PINs that were replaced, in the form before the history key, newest
    /// first; at most [`MAX_HISTORY`]. Read, checked once more at the next change, then dropped.
    pub history: Vec<HistoryEntry>,
    /// The history as keyed hashes; `None` until a change remembers a PIN.
    pub keyed: Option<KeyedHistory>,
    /// The unlock index; `None` for a record that works with the PIN only.
    pub unlock: Option<UnlockRecord>,
}

/// Why a record could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The file exists and cannot be trusted. The caller refuses the user's PIN; it does not start
    /// from an empty record.
    Untrusted,
}

/// The file as TOML: the numbers as numbers, the bytes as hexadecimal text.
#[derive(Serialize, Deserialize)]
struct FileText {
    /// The version of the format.
    version: u32,
    /// Argon2 memory in KiB.
    memory_kib: u32,
    /// Argon2 passes.
    passes: u32,
    /// Argon2 lanes.
    lanes: u32,
    /// The salt, in hexadecimal.
    salt: String,
    /// The public blob, in hexadecimal.
    public: String,
    /// The private blob, in hexadecimal.
    private: String,
    /// The Unix time of the last `SetPin` or `ChangePin`.
    #[serde(default)]
    changed_at: Option<u64>,
    /// The history, newest first; a record written before it existed has none.
    #[serde(default)]
    history: Vec<HistoryText>,
    /// The keyed history; absent until a change remembers a PIN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keyed_history: Option<KeyedText>,
    /// The unlock index; absent for a record that works with the PIN only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unlock: Option<UnlockText>,
}

/// The unlock index as TOML: every field is required except the match branch, so a part of it is
/// not a record.
#[derive(Serialize, Deserialize)]
struct UnlockText {
    /// The handle of the index.
    index: u32,
    /// K's public blob, in hexadecimal.
    public: String,
    /// K's private blob, in hexadecimal.
    private: String,
    /// The digest of the index's pin branch, in hexadecimal.
    pin_branch: String,
    /// The digest of the index's lock branch, in hexadecimal.
    lock_branch: String,
    /// The digest of the root key's match branch, in hexadecimal; absent when the root key has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    match_branch: Option<String>,
    /// The Agent key's public blob, in hexadecimal.
    agent_public: String,
}

/// The keyed history as TOML: every field is required, so a part of it is not a record.
#[derive(Serialize, Deserialize)]
struct KeyedText {
    /// Argon2 memory in KiB.
    memory_kib: u32,
    /// Argon2 passes.
    passes: u32,
    /// Argon2 lanes.
    lanes: u32,
    /// The history salt, in hexadecimal.
    salt: String,
    /// The history key's public blob, in hexadecimal.
    public: String,
    /// The history key's private blob, in hexadecimal.
    private: String,
    /// The keyed hashes, in hexadecimal, newest first.
    entries: Vec<String>,
}

/// A history entry as TOML.
#[derive(Serialize, Deserialize)]
struct HistoryText {
    /// Argon2 memory in KiB.
    memory_kib: u32,
    /// Argon2 passes.
    passes: u32,
    /// Argon2 lanes.
    lanes: u32,
    /// The salt, in hexadecimal.
    salt: String,
    /// The result, in hexadecimal.
    hash: String,
}

/// The records of every user, under one root directory with a directory per user id.
pub struct PinRecordStore {
    /// The directory that holds a directory per user (the user policy store's root).
    root: PathBuf,
    /// The user id that must own the files: the Agent's own.
    owner_uid: u32,
}

impl PinRecordStore {
    /// The store under `root`, whose files must be owned by `owner_uid`.
    pub fn new(root: impl Into<PathBuf>, owner_uid: u32) -> Self {
        Self {
            root: root.into(),
            owner_uid,
        }
    }

    /// Deletes the record of `uid`, and with it the wrapped root key that the PIN opens (the
    /// destructive reset of ADR-0003). A record that is not there is not an error, so a reset that
    /// stopped half way is finished by the next one (`a_half_done_reset_is_finished_by_the_next`).
    ///
    /// # Errors
    ///
    /// The I/O error that stopped the deletion.
    pub fn delete(&self, uid: u32) -> io::Result<()> {
        match fs::remove_file(self.path(uid)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The users that have a directory in the store, whose name is a user id, in ascending order.
    /// A directory whose name is not a number is passed over; an unreadable root gives none. Whether
    /// a user's record can be trusted is for [`PinRecordStore::load`] to say.
    pub fn uids(&self) -> Vec<u32> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut uids: Vec<u32> = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect();
        uids.sort_unstable();
        uids
    }

    /// The path of the record of `uid`.
    pub fn path(&self, uid: u32) -> PathBuf {
        self.root.join(uid.to_string()).join(FILE_NAME)
    }

    /// The record of `uid`: `None` when there is no file.
    ///
    /// # Errors
    ///
    /// [`RecordError::Untrusted`] when the file exists and cannot be trusted or read.
    pub fn load(&self, uid: u32) -> Result<Option<PinRecord>, RecordError> {
        let Some((text, meta)) = read_trusted(&self.path(uid), self.owner_uid, MAX_FILE_BYTES)?
        else {
            return Ok(None);
        };
        let parsed: FileText = toml::from_str(&text).map_err(|_| RecordError::Untrusted)?;
        let params = Params {
            memory_kib: parsed.memory_kib,
            passes: parsed.passes,
            lanes: parsed.lanes,
        };
        let salt: [u8; SALT_BYTES] = unhex(&parsed.salt)
            .and_then(|b| b.try_into().ok())
            .ok_or(RecordError::Untrusted)?;
        let (public, private) = (
            unhex(&parsed.public).ok_or(RecordError::Untrusted)?,
            unhex(&parsed.private).ok_or(RecordError::Untrusted)?,
        );
        if parsed.history.len() > MAX_HISTORY {
            return Err(RecordError::Untrusted);
        }
        let history = parsed
            .history
            .iter()
            .map(|entry| {
                let params = Params {
                    memory_kib: entry.memory_kib,
                    passes: entry.passes,
                    lanes: entry.lanes,
                };
                Some(HistoryEntry {
                    params,
                    salt: unhex(&entry.salt)?.try_into().ok()?,
                    hash: unhex(&entry.hash)?.try_into().ok()?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .filter(|entries| entries.iter().all(|e| e.params.acceptable()))
            .ok_or(RecordError::Untrusted)?;
        let keyed = parsed
            .keyed_history
            .as_ref()
            .map(|text| keyed_from(text, &salt))
            .transpose()?;
        let unlock = parsed.unlock.as_ref().map(unlock_from).transpose()?;
        if parsed.version != VERSION
            || !params.acceptable()
            || public.is_empty()
            || private.is_empty()
        {
            return Err(RecordError::Untrusted);
        }
        let changed_at = match parsed.changed_at {
            Some(t) => t,
            None => {
                let mtime = meta.modified().map_err(|_| RecordError::Untrusted)?;
                let seconds = mtime
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| RecordError::Untrusted)?;
                seconds.as_secs()
            }
        };
        Ok(Some(PinRecord {
            params,
            salt,
            blobs: Blobs { public, private },
            changed_at,
            history,
            keyed,
            unlock,
        }))
    }

    /// Writes the record of `uid`: a new file next to the old one with mode 0600, then a rename over
    /// it. The user's directory is made (mode 0700) when it is not there.
    ///
    /// # Errors
    ///
    /// The I/O error that stopped the write; the old record is then still there, unchanged.
    pub fn save(&self, uid: u32, record: &PinRecord) -> io::Result<()> {
        let path = self.path(uid);
        let dir = path.parent().expect("a record has a directory");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let text = toml::to_string(&FileText {
            version: VERSION,
            memory_kib: record.params.memory_kib,
            passes: record.params.passes,
            lanes: record.params.lanes,
            salt: hex(&record.salt),
            public: hex(&record.blobs.public),
            private: hex(&record.blobs.private),
            changed_at: Some(record.changed_at),
            history: record
                .history
                .iter()
                .take(MAX_HISTORY)
                .map(|entry| HistoryText {
                    memory_kib: entry.params.memory_kib,
                    passes: entry.params.passes,
                    lanes: entry.params.lanes,
                    salt: hex(&entry.salt),
                    hash: hex(&entry.hash),
                })
                .collect(),
            keyed_history: record.keyed.as_ref().map(|keyed| KeyedText {
                memory_kib: keyed.params.memory_kib,
                passes: keyed.params.passes,
                lanes: keyed.params.lanes,
                salt: hex(&keyed.salt),
                public: hex(&keyed.key.public),
                private: hex(&keyed.key.private),
                entries: keyed
                    .entries
                    .iter()
                    .take(MAX_HISTORY)
                    .map(|entry| hex(entry))
                    .collect(),
            }),
            unlock: record.unlock.as_ref().map(|record| UnlockText {
                index: record.unlock.index,
                public: hex(&record.unlock.key.public),
                private: hex(&record.unlock.key.private),
                pin_branch: hex(&record.unlock.pin_branch),
                lock_branch: hex(&record.unlock.lock_branch),
                match_branch: record
                    .unlock
                    .match_branch
                    .as_ref()
                    .map(|digest| hex(digest)),
                agent_public: hex(&record.agent_public),
            }),
        })
        .map_err(io::Error::other)?;
        replace_file(dir, &path, FILE_NAME, text.as_bytes())
    }
}

/// The keyed history in `text`, or [`RecordError::Untrusted`] for anything malformed: a salt,
/// blob or hash that is not hexadecimal of its length, an empty blob, more than [`MAX_HISTORY`]
/// entries, a cost outside the accepted range, or a history salt equal to the root key's `salt`
/// (`the_history_salt_is_never_a_root_key_salt`).
fn keyed_from(text: &KeyedText, salt: &[u8; SALT_BYTES]) -> Result<KeyedHistory, RecordError> {
    let params = Params {
        memory_kib: text.memory_kib,
        passes: text.passes,
        lanes: text.lanes,
    };
    let history_salt: [u8; SALT_BYTES] = unhex(&text.salt)
        .and_then(|b| b.try_into().ok())
        .ok_or(RecordError::Untrusted)?;
    let key = Blobs {
        public: unhex(&text.public).ok_or(RecordError::Untrusted)?,
        private: unhex(&text.private).ok_or(RecordError::Untrusted)?,
    };
    let entries = text
        .entries
        .iter()
        .map(|entry| unhex(entry)?.try_into().ok())
        .collect::<Option<Vec<[u8; 32]>>>()
        .ok_or(RecordError::Untrusted)?;
    if !params.acceptable()
        || &history_salt == salt
        || key.public.is_empty()
        || key.private.is_empty()
        || entries.len() > MAX_HISTORY
    {
        return Err(RecordError::Untrusted);
    }
    Ok(KeyedHistory {
        params,
        salt: history_salt,
        key,
        entries,
    })
}

/// The first and last handle an unlock index may have: the range the provider takes it from.
const UNLOCK_INDEXES: std::ops::RangeInclusive<u32> = 0x0180_0000..=0x01BF_FFFF;

/// The unlock index in `text`, or [`RecordError::Untrusted`] for anything malformed: a handle
/// outside the provider's range, a blob that is not hexadecimal or is empty, or a digest that is not
/// 32 bytes (`an_unlock_table_of_the_wrong_shape_is_refused`). Such a record is refused whole,
/// never read as a PIN-only record.
fn unlock_from(text: &UnlockText) -> Result<UnlockRecord, RecordError> {
    let digest = |text: &str| -> Option<[u8; 32]> { unhex(text)?.try_into().ok() };
    let key = Blobs {
        public: unhex(&text.public).ok_or(RecordError::Untrusted)?,
        private: unhex(&text.private).ok_or(RecordError::Untrusted)?,
    };
    let agent_public = unhex(&text.agent_public).ok_or(RecordError::Untrusted)?;
    let match_branch = match &text.match_branch {
        Some(text) => Some(digest(text).ok_or(RecordError::Untrusted)?),
        None => None,
    };
    if !UNLOCK_INDEXES.contains(&text.index)
        || key.public.is_empty()
        || key.private.is_empty()
        || agent_public.is_empty()
    {
        return Err(RecordError::Untrusted);
    }
    Ok(UnlockRecord {
        unlock: Unlock {
            key,
            index: text.index,
            pin_branch: digest(&text.pin_branch).ok_or(RecordError::Untrusted)?,
            lock_branch: digest(&text.lock_branch).ok_or(RecordError::Untrusted)?,
            match_branch,
        },
        agent_public,
    })
}

/// The text of the file `path` and what the system says about the file, `None` when there is none. The
/// file has to be a regular one of `owner_uid` that nobody else may read, of at most
/// `most` bytes.
pub(crate) fn read_trusted(
    path: &Path,
    owner_uid: u32,
    most: u64,
) -> Result<Option<(String, fs::Metadata)>, RecordError> {
    // Checked on the open file, which is neither a followed link nor a FIFO waited on
    // (R-27, #369).
    let file = match crate::policy::load::open_regular(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RecordError::Untrusted),
    };
    let meta = file.metadata().map_err(|_| RecordError::Untrusted)?;
    let trusted =
        meta.uid() == owner_uid && meta.permissions().mode() & 0o077 == 0 && meta.len() <= most;
    if !trusted {
        return Err(RecordError::Untrusted);
    }
    let mut text = String::new();
    io::Read::read_to_string(&mut io::Read::take(file, most + 1), &mut text)
        .map_err(|_| RecordError::Untrusted)?;
    Ok(Some((text, meta)))
}

/// Replaces the file `path`, named `file_name` in `dir`, with `bytes`: writes them to a temporary
/// file in `dir`, mode 0600, renames it over `path` and flushes `dir`, so that a reader sees the old
/// file or the new one and never a part (R-22, #364). The temporary file is removed on an error.
pub(crate) fn replace_file(
    dir: &Path,
    path: &Path,
    file_name: &str,
    bytes: &[u8],
) -> io::Result<()> {
    let temporary = dir.join(format!(".{file_name}.{}", std::process::id()));
    let result = write_new(&temporary, bytes)
        .and_then(|()| fs::rename(&temporary, path))
        // The rename is on disk only once its directory is (R-22, #364).
        .and_then(|()| fs::File::open(dir)?.sync_all());
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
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

/// Lower-case hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of a hexadecimal text, or `None` for an odd length or a character that is not a digit.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// The Unix time of the last `SetPin` or `ChangePin`.
///
/// Returns 0 if the clock is before 1970.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Determines if a PIN is current, expires soon, or has expired.
///
/// A PIN expires `expiry_days` days after it was set or changed.
/// A time in the future counts as now.
pub fn expiry(changed_at: u64, now: u64, expiry_days: Option<u32>) -> Expiry {
    let Some(days) = expiry_days else {
        return Expiry::Current;
    };
    let start = changed_at.min(now);
    let deadline = start.saturating_add(u64::from(days) * 86_400);
    if now >= deadline {
        Expiry::Expired
    } else {
        let left = deadline - now;
        if left <= EXPIRY_REMINDER_DAYS * 86_400 {
            Expiry::ExpiresSoon {
                days_left: left.div_ceil(86_400),
            }
        } else {
            Expiry::Current
        }
    }
}

#[cfg(test)]
mod tests;
