//! The passkey database: reads and writes the KDBX 4 file that holds only passkeys, and signs.
//!
//! C4 component: `kpxcDatabase`
//!
//! KDBX 4 is KeePassXC's file format. The file belongs to the person, who may open, copy and
//! synchronise it with KeePassXC at any time, so this module uses KeePassXC's own field names and
//! never assumes that it is the only writer. [`PasskeyFile`] names the file and its password;
//! [`PasskeyFile::open`] decrypts it into an [`OpenDatabase`], which finds passkeys and signs with
//! them. Every private key of the file is in memory while an [`OpenDatabase`] exists, so a caller
//! opens one for a request and drops it after the signature.
//!
//! What it refuses, and why:
//!
//! - A file that holds anything but passkeys: Linux Hello must never hold the secret to a person's
//!   passwords (ADR-0035, decision 3; P-79).
//! - A file it did not find as it had read it: someone else wrote in between, so the change is made
//!   again on the new content (decision 7; P-81).
//! - A damaged file, or one that asks for more memory or time than [`Limits`] allows (P-23).
//!
//! Signing never writes the file (P-80). No error, `Debug` text or return value holds a private key
//! (P-10); an [`Error`] therefore never repeats what the `keepass` library said about the content.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::{fields, DatabaseOpenError, Entry, EntryId, Value};
use keepass::{Database, DatabaseKey};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use p256::SecretKey;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

mod header;
#[cfg(test)]
mod tests;

pub use header::Limits;

/// KeePassXC's field for the private key, as a PKCS #8 text ("-----BEGIN PRIVATE KEY-----").
const PRIVATE_KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
/// KeePassXC's field for the website's name (its relying party id).
const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
/// KeePassXC's field for the credential ID, base64url.
const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
/// The name older versions used for [`CREDENTIAL_ID`]; KeePassXC prefers it when both exist.
const OLD_CREDENTIAL_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
/// KeePassXC's field for the website's number for the account, base64url.
const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
/// KeePassXC's field for the account name.
const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
/// The name another program uses for [`USERNAME`]; KeePassXC prefers it when both exist.
const OTHER_USERNAME: &str = "KPXC_PASSKEY_USERNAME";
/// KeePassXC's field for the flag "this passkey may be copied".
const BACKUP_ELIGIBLE: &str = "KPEX_PASSKEY_FLAG_BE";
/// KeePassXC's field for the flag "this passkey is copied".
const BACKUP_STATE: &str = "KPEX_PASSKEY_FLAG_BS";
/// What every passkey field of KeePassXC starts with.
const PASSKEY_PREFIX: &str = "KPEX_PASSKEY_";
/// The tag and icon KeePassXC gives a passkey.
const TAG: &str = "Passkey";
/// See [`TAG`].
const ICON: usize = 13;

/// The largest file that is read. A passkey takes about one kilobyte.
const MAX_FILE: u64 = 16 * 1024 * 1024;
/// How often a write starts again because the file changed, before it gives up.
const ATTEMPTS: usize = 5;
/// Length of a new credential ID, the same as KeePassXC's.
const CREDENTIAL_ID_LENGTH: usize = 32;
/// The longest user handle WebAuthn allows.
const MAX_USER_HANDLE: usize = 64;

/// Why the passkey database could not be used. It never carries content of the file (P-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The file could not be read.
    Read(io::ErrorKind),
    /// The new file could not be written; the old one is unchanged.
    Write(io::ErrorKind),
    /// The file is larger than 16 MiB.
    TooLarge,
    /// The file is of another KeePass format than KDBX 4.
    NotKdbx4,
    /// Opening the file needs more memory or time than [`Limits`] allows.
    KeyDerivationTooExpensive,
    /// The password does not open the file, or its header was altered.
    WrongPassword,
    /// The file is damaged or is no KeePass file.
    Malformed,
    /// The file holds something besides passkeys, such as a password (ADR-0035, decision 3).
    NotOnlyPasskeys,
    /// The file holds no usable passkey with this credential ID for this website.
    NoSuchPasskey,
    /// The request is not one a website can make, for example an empty website name.
    BadRequest,
    /// Another program changed the file at every attempt to write it.
    KeepsChanging,
    /// The new file did not read back as it was written; the old one is unchanged.
    NotReadBack,
    /// The system gave no random bytes.
    NoRandomness,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(kind) => write!(f, "the passkey database cannot be read: {kind}"),
            Self::Write(kind) => write!(f, "the passkey database cannot be written: {kind}"),
            Self::TooLarge => f.write_str("the passkey database is larger than 16 MiB"),
            Self::NotKdbx4 => f.write_str("the passkey database is not in the KDBX 4 format"),
            Self::KeyDerivationTooExpensive => {
                f.write_str("the passkey database asks for too much memory or time to open")
            }
            Self::WrongPassword => f.write_str("the password does not open the passkey database"),
            Self::Malformed => f.write_str("the passkey database is damaged"),
            Self::NotOnlyPasskeys => {
                f.write_str("the passkey database holds something besides passkeys")
            }
            Self::NoSuchPasskey => f.write_str("no such passkey for this website"),
            Self::BadRequest => f.write_str("the passkey request is not valid"),
            Self::KeepsChanging => {
                f.write_str("another program keeps changing the passkey database")
            }
            Self::NotReadBack => {
                f.write_str("the new passkey database did not read back as written")
            }
            Self::NoRandomness => f.write_str("the system gave no random bytes"),
        }
    }
}

impl std::error::Error for Error {}

/// What a passkey says about itself, without its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    /// The website the passkey is for, such as `example.org`.
    pub relying_party: String,
    /// The number under which the website knows the passkey.
    pub credential_id: Vec<u8>,
    /// The website's number for the account, at most 64 bytes; empty if the entry has none.
    pub user_handle: Vec<u8>,
    /// The account name, for the person to read.
    pub user_name: String,
    /// The `BE` flag of WebAuthn: the passkey may be copied. A website refuses a sign-in whose flag
    /// differs from the one at creation, so the authenticator data must repeat it.
    pub backup_eligible: bool,
    /// The `BS` flag of WebAuthn: the passkey is copied.
    pub backup_state: bool,
    /// When the passkey was made, in seconds since the Unix epoch; 0 when the file does not say, or says
    /// a time before it.
    pub created_at: u64,
}

/// What a website asks for when a passkey is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewPasskey<'a> {
    /// The website, printable ASCII such as `example.org`.
    pub relying_party: &'a str,
    /// The website's number for the account, 1 to 64 bytes.
    pub user_handle: &'a [u8],
    /// The account name. Control characters become spaces, and spaces at either end are dropped,
    /// because the file format does not keep them.
    pub user_name: &'a str,
}

/// A passkey that is now in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedPasskey {
    /// The number under which the website will ask for it.
    pub credential_id: Vec<u8>,
    /// The public key for the website, uncompressed SEC 1: `0x04`, then 32 bytes X and 32 bytes Y.
    pub public_key: [u8; 65],
}

/// The passkey database as a file and the password that opens it.
pub struct PasskeyFile {
    /// Where the file is.
    path: PathBuf,
    /// The person's password for it; wiped from memory when this is dropped.
    password: Zeroizing<String>,
    /// The most work opening it may take.
    limits: Limits,
}

impl fmt::Debug for PasskeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyFile").finish_non_exhaustive()
    }
}

impl PasskeyFile {
    /// Names a file and its password. Nothing is read yet.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, password: Zeroizing<String>) -> Self {
        Self {
            path: path.into(),
            password,
            limits: Limits::default(),
        }
    }

    /// Creates the file with no passkey in it, readable by its owner only.
    ///
    /// # Errors
    /// [`Error::Write`] with [`io::ErrorKind::AlreadyExists`] when there is a file; it is not touched.
    pub fn create(&self) -> Result<(), Error> {
        let mut config = DatabaseConfig::default();
        if let KdfConfig::Argon2 {
            iterations, memory, ..
        } = &mut config.kdf_config
        {
            // The library's own default takes 1 MiB, which makes guessing the password cheap.
            *memory = 64 * 1024 * 1024;
            *iterations = 10;
        }
        let new = self.write_beside(&Database::with_config(config))?;
        new.persist_noclobber(&self.path)
            .map_err(|e| Error::Write(e.error.kind()))?;
        sync_directory(&self.path)
    }

    /// Reads and decrypts the file.
    ///
    /// # Errors
    /// Every [`Error`] that is about reading, and [`Error::NotOnlyPasskeys`].
    pub fn open(&self) -> Result<OpenDatabase, Error> {
        OpenDatabase::parse(&read_file(&self.path)?, &self.password, &self.limits)
    }

    /// Makes a new ES256 passkey and stores it.
    ///
    /// # Errors
    /// [`Error::BadRequest`], or any error of reading and writing; then the file is unchanged.
    pub fn add(&self, new: &NewPasskey<'_>) -> Result<CreatedPasskey, Error> {
        self.add_with(new, || {})
    }

    /// [`Self::add`], calling `before_check` just before the file is compared with what was read.
    ///
    /// # Errors
    /// Those of [`Self::add`].
    fn add_with(
        &self,
        new: &NewPasskey<'_>,
        before_check: impl FnMut(),
    ) -> Result<CreatedPasskey, Error> {
        let website = new.relying_party;
        if website.is_empty()
            || !website.bytes().all(|b| b.is_ascii_graphic())
            || !(1..=MAX_USER_HANDLE).contains(&new.user_handle.len())
        {
            return Err(Error::BadRequest);
        }
        let key = new_key()?;
        let mut credential_id = vec![0; CREDENTIAL_ID_LENGTH];
        getrandom::fill(&mut credential_id).map_err(|_| Error::NoRandomness)?;
        let pem = key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| Error::Malformed)?;
        let user_name: String = new
            .user_name
            .chars()
            .map(|c| if storable(c) { c } else { ' ' })
            .collect();
        let user_name = user_name.trim();

        self.change(
            |database| {
                let mut root = database.root_mut();
                let mut entry = root.add_entry();
                entry.set_unprotected(fields::TITLE, format!("{website} (Passkey)"));
                entry.set_unprotected(fields::USERNAME, user_name);
                // KeePassXC finds a passkey by the address of its entry.
                entry.set_unprotected(fields::URL, format!("https://{website}"));
                entry.set_unprotected(USERNAME, user_name);
                entry.set_protected(CREDENTIAL_ID, URL_SAFE_NO_PAD.encode(&credential_id));
                entry.set_protected(PRIVATE_KEY, pem.as_str());
                entry.set_unprotected(RELYING_PARTY, website);
                entry.set_protected(USER_HANDLE, URL_SAFE_NO_PAD.encode(new.user_handle));
                entry.set_unprotected(BACKUP_ELIGIBLE, "1");
                entry.set_unprotected(BACKUP_STATE, "1");
                entry.tags.push(TAG.to_owned());
                entry.set_icon_builtin(ICON);
                Ok(())
            },
            before_check,
        )?;

        let point = key.public_key().to_sec1_point(false);
        let public_key = point.as_bytes().try_into().map_err(|_| Error::Malformed)?;
        Ok(CreatedPasskey {
            credential_id,
            public_key,
        })
    }

    /// Deletes a passkey for good, with its older versions. It does not go to a recycle bin.
    ///
    /// # Errors
    /// [`Error::NoSuchPasskey`], or any error of reading and writing; then the file is unchanged.
    pub fn delete(&self, relying_party: &str, credential_id: &[u8]) -> Result<(), Error> {
        self.change(
            |database| {
                let id = find_entry(database, relying_party, credential_id)?;
                let mut entry = database.entry_mut(id).ok_or(Error::NoSuchPasskey)?;
                entry.track_changes().remove();
                Ok(())
            },
            || {},
        )
    }

    /// Changes the file as ADR-0035, decision 7 says: reads it, writes the changed content to a new
    /// file, reads that back, and replaces the old file only if it is still what was read. If it is
    /// not, everything starts again from the new content. `before_check` runs just before that check.
    ///
    /// Between the check and the replacement another program can still write; the file system offers
    /// no way to do both in one step. That moment is a few microseconds long.
    ///
    /// # Errors
    /// Those of `edit`, of reading and of writing; then the file is unchanged.
    fn change(
        &self,
        mut edit: impl FnMut(&mut Database) -> Result<(), Error>,
        mut before_check: impl FnMut(),
    ) -> Result<(), Error> {
        for _ in 0..ATTEMPTS {
            let old = read_file(&self.path)?;
            let mut database = OpenDatabase::parse(&old, &self.password, &self.limits)?.database;
            edit(&mut database)?;
            // KeePassXC saves as KDBX 4.0, and the library writes only 4.1 (spike 0598).
            database.upgrade().map_err(|_| Error::NotKdbx4)?;
            let new = self.write_beside(&database)?;
            before_check();
            if read_file(&self.path)? != old {
                continue;
            }
            let permissions = std::fs::metadata(&self.path)
                .map_err(|e| Error::Read(e.kind()))?
                .permissions();
            new.as_file()
                .set_permissions(permissions)
                .map_err(|e| Error::Write(e.kind()))?;
            new.persist(&self.path)
                .map_err(|e| Error::Write(e.error.kind()))?;
            return sync_directory(&self.path);
        }
        Err(Error::KeepsChanging)
    }

    /// Writes `database` to a new file in the same directory and reads it back from there. The new
    /// file is removed when the returned handle is dropped without being kept.
    ///
    /// # Errors
    /// [`Error::Write`], or [`Error::NotReadBack`] when the content differs.
    fn write_beside(&self, database: &Database) -> Result<NamedTempFile, Error> {
        let mut bytes = Vec::new();
        database
            .save(&mut bytes, database_key(&self.password))
            .map_err(|_| Error::NotReadBack)?;
        let mut new =
            NamedTempFile::new_in(directory(&self.path)).map_err(|e| Error::Write(e.kind()))?;
        new.write_all(&bytes)
            .and_then(|()| new.as_file().sync_all())
            .map_err(|e| Error::Write(e.kind()))?;
        let read = OpenDatabase::parse(&read_file(new.path())?, &self.password, &self.limits)
            .map_err(|_| Error::NotReadBack)?;
        if same_content(database, &read.database) {
            Ok(new)
        } else {
            Err(Error::NotReadBack)
        }
    }
}

/// The decrypted passkey database, as it was when it was read. It holds every private key of the
/// file; drop it as soon as the request is answered.
pub struct OpenDatabase {
    /// The content, in the library's form. Its protected fields are wiped when it is dropped.
    database: Database,
}

impl fmt::Debug for OpenDatabase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenDatabase").finish_non_exhaustive()
    }
}

impl OpenDatabase {
    /// Decrypts the bytes of a file and checks that they hold only passkeys.
    ///
    /// # Errors
    /// Every [`Error`] that is about the content of a file.
    pub fn parse(file: &[u8], password: &str, limits: &Limits) -> Result<Self, Error> {
        header::check(file, limits)?;
        // The library can panic on content that carries the right password and is still not what a
        // KeePass program writes. That must refuse the file, not end the daemon.
        let parsed = catch_unwind(AssertUnwindSafe(|| {
            Database::parse(file, database_key(password))
        }))
        .map_err(|_| Error::Malformed)?;
        let database = parsed.map_err(|e| match e {
            DatabaseOpenError::Key(_) => Error::WrongPassword,
            _ => Error::Malformed,
        })?;
        if holds_only_passkeys(&database) {
            Ok(Self { database })
        } else {
            Err(Error::NotOnlyPasskeys)
        }
    }

    /// The passkeys for one website that this bridge can sign with: ES256 keys outside the recycle
    /// bin. The name must match exactly.
    #[must_use]
    pub fn passkeys(&self, relying_party: &str) -> Vec<Passkey> {
        usable(&self.database, Some(relying_party))
            .map(|(_, passkey)| passkey)
            .collect()
    }

    /// Every passkey of the file that this bridge can sign with, whatever its website.
    #[must_use]
    pub fn all_passkeys(&self) -> Vec<Passkey> {
        usable(&self.database, None)
            .map(|(_, passkey)| passkey)
            .collect()
    }

    /// Signs a sign-in: ECDSA with SHA-256 over the authenticator data and the hash of the browser's
    /// client data, in the DER form that WebAuthn uses.
    ///
    /// # Errors
    /// [`Error::NoSuchPasskey`] when the website has no such passkey, and [`Error::BadRequest`] when
    /// the authenticator data is for another website.
    pub fn sign(
        &self,
        relying_party: &str,
        credential_id: &[u8],
        authenticator_data: &[u8],
        client_data_hash: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let website = Sha256::digest(relying_party.as_bytes());
        // 32 bytes hash of the website, 1 byte flags, 4 bytes counter.
        if authenticator_data.len() < 37 || authenticator_data[..32] != website[..] {
            return Err(Error::BadRequest);
        }
        let id = find_entry(&self.database, relying_party, credential_id)?;
        let entry = self.database.entry(id).ok_or(Error::NoSuchPasskey)?;
        let key = signing_key(&entry).ok_or(Error::NoSuchPasskey)?;
        let message = [authenticator_data, client_data_hash].concat();
        let signature: Signature = key.sign(&message);
        Ok(signature.to_der().as_bytes().to_vec())
    }
}

/// The library's form of the password. It wipes itself when dropped.
fn database_key(password: &str) -> DatabaseKey {
    DatabaseKey::new().with_password(password)
}

/// Makes a new P-256 private key from the system's random numbers.
///
/// # Errors
/// [`Error::NoRandomness`].
fn new_key() -> Result<SecretKey, Error> {
    let mut bytes = Zeroizing::new([0; 32]);
    loop {
        getrandom::fill(bytes.as_mut_slice()).map_err(|_| Error::NoRandomness)?;
        // About one try in 2^32 is not a valid key.
        if let Ok(key) = SecretKey::from_slice(bytes.as_slice()) {
            return Ok(key);
        }
    }
}

/// Whether the file format can hold this character unchanged.
fn storable(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}')
}

/// Reads a whole file of at most [`MAX_FILE`] bytes.
///
/// # Errors
/// [`Error::Read`] or [`Error::TooLarge`].
fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|e| Error::Read(e.kind()))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

/// The directory a file is in.
fn directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Makes a replaced file last through a power failure.
///
/// # Errors
/// [`Error::Write`].
fn sync_directory(path: &Path) -> Result<(), Error> {
    File::open(directory(path))
        .and_then(|directory| directory.sync_all())
        .map_err(|e| Error::Write(e.kind()))
}

/// The value of a field, or nothing when it is missing or empty.
fn field<'a>(entry: &'a Entry, name: &str) -> Option<&'a str> {
    entry.get(name).filter(|value| !value.is_empty())
}

/// The credential ID text of an entry, read as KeePassXC reads it.
fn credential_id_text(entry: &Entry) -> Option<&str> {
    field(entry, OLD_CREDENTIAL_ID).or_else(|| field(entry, CREDENTIAL_ID))
}

/// Whether the file holds passkeys and nothing else (P-79): no attached file, no entry that is not a
/// passkey, and no secret beside a passkey, not even in an older version of its entry.
fn holds_only_passkeys(database: &Database) -> bool {
    database.num_attachments() == 0
        && database.iter_all_entries().all(|entry| {
            let is_passkey = [PRIVATE_KEY, RELYING_PARTY]
                .iter()
                .all(|name| field(&entry, name).is_some())
                && credential_id_text(&entry).is_some();
            let older = entry.history.iter().flat_map(|h| h.get_entries());
            is_passkey && !holds_other_secret(&entry) && !older.into_iter().any(holds_other_secret)
        })
}

/// Whether an entry has a password, a one-time-password secret or any other protected field that is
/// not part of a passkey.
fn holds_other_secret(entry: &Entry) -> bool {
    entry.fields.iter().any(|(name, value)| {
        !value.get().is_empty()
            && !name.starts_with(PASSKEY_PREFIX)
            && (value.is_protected() || name == fields::PASSWORD || name == fields::OTP)
    })
}

/// The private key of an entry, if it is a P-256 key.
fn signing_key(entry: &Entry) -> Option<SigningKey> {
    let key = SecretKey::from_pkcs8_pem(field(entry, PRIVATE_KEY)?).ok()?;
    Some(SigningKey::from(key))
}

/// Decodes base64url with or without padding.
fn decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// The entries KeePassXC has moved to its recycle bin: deleted for the person, so never served.
fn recycled(database: &Database) -> HashSet<EntryId> {
    let mut found = HashSet::new();
    let mut groups: Vec<_> = database
        .recycle_bin()
        .map(|bin| bin.id())
        .into_iter()
        .collect();
    while let Some(id) = groups.pop() {
        if let Some(group) = database.group(id) {
            found.extend(group.entry_ids());
            groups.extend(group.group_ids());
        }
    }
    found
}

/// The passkeys that can sign, with their entries: those of `relying_party`, or of every website when it
/// is `None`.
fn usable<'a>(
    database: &'a Database,
    relying_party: Option<&'a str>,
) -> impl Iterator<Item = (EntryId, Passkey)> + 'a {
    let recycled = recycled(database);
    database.iter_all_entries().filter_map(move |entry| {
        let website = field(&entry, RELYING_PARTY)?;
        if relying_party.is_some_and(|asked| asked != website) || recycled.contains(&entry.id()) {
            return None;
        }
        signing_key(&entry)?;
        // KeePassXC takes a missing flag as set.
        let flag = |name| field(&entry, name).is_none_or(|value| matches!(value, "1" | "true"));
        let passkey = Passkey {
            relying_party: website.to_owned(),
            credential_id: decode(credential_id_text(&entry)?)?,
            user_handle: decode(field(&entry, USER_HANDLE).unwrap_or_default())?,
            user_name: field(&entry, OTHER_USERNAME)
                .or_else(|| field(&entry, USERNAME))
                .unwrap_or_default()
                .to_owned(),
            backup_eligible: flag(BACKUP_ELIGIBLE),
            backup_state: flag(BACKUP_STATE),
            created_at: entry.times.creation.map_or(0, |at| {
                unix_seconds(
                    [at.year().into(), at.month().into(), at.day().into()],
                    [at.hour().into(), at.minute().into(), at.second().into()],
                )
            }),
        };
        Some((entry.id(), passkey))
    })
}

/// The seconds from the Unix epoch to a date (year, month, day) and time (hour, minute, second) in UTC,
/// which is what the file holds; 0 for one before the epoch.
fn unix_seconds([year, month, day]: [i64; 3], [hour, minute, second]: [i64; 3]) -> u64 {
    // Years that begin in March, so that a leap day is the last day of its year. 719468 days lie between
    // 1 March of the year 0 and the epoch.
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days =
        365 * year + year.div_euclid(4) - year.div_euclid(100) + year.div_euclid(400) + day_of_year
            - 719_468;
    u64::try_from(days * 86_400 + hour * 3_600 + minute * 60 + second).unwrap_or(0)
}

/// The entry of one passkey of one website.
///
/// # Errors
/// [`Error::NoSuchPasskey`], also when the passkey exists for another website (P-03).
fn find_entry(
    database: &Database,
    relying_party: &str,
    credential_id: &[u8],
) -> Result<EntryId, Error> {
    usable(database, Some(relying_party))
        .find(|(_, passkey)| passkey.credential_id == credential_id)
        .map(|(id, _)| id)
        .ok_or(Error::NoSuchPasskey)
}

/// Whether two databases hold the same groups and the same entries with the same fields and the same
/// number of older versions. An empty field counts as a missing one.
fn same_content(a: &Database, b: &Database) -> bool {
    let filled = |entry: &Entry| -> usize {
        entry
            .fields
            .values()
            .filter(|value| !value.get().is_empty())
            .count()
    };
    let versions = |entry: &Entry| entry.history.as_ref().map_or(0, |h| h.get_entries().len());
    a.num_entries() == b.num_entries()
        && a.num_groups() == b.num_groups()
        && a.iter_all_entries().all(|entry| {
            b.entry(entry.id()).is_some_and(|other| {
                entry.parent().id() == other.parent().id()
                    && filled(&entry) == filled(&other)
                    && versions(&entry) == versions(&other)
                    && entry.fields.iter().all(|(name, value)| {
                        value.get().is_empty()
                            || other.fields.get(name).map(Value::get) == Some(value.get())
                    })
            })
        })
}
