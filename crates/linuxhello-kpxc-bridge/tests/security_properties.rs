//! Tests for the security properties that the KeePassXC provider bridge (C4 container `kpxcBridge`) owns.
//!
//! Each test is named after its property in `docs/security/properties.md`. The tests of the service
//! are in `server.rs`.
//!
//! The databases here are written with the `keepass` library in the way KeePassXC writes them. No
//! KeePassXC runs in these tests; spike 0598 tried the two together.

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::{fields, Entry, Value};
use keepass::{Database, DatabaseKey};
use linuxhello_kpxc_bridge::database::{Error, Limits, NewPasskey, OpenDatabase, PasskeyFile};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::LazyLock;
use zeroize::Zeroizing;

const WEBSITE: &str = "example.org";
const HASH: [u8; 32] = [7; 32];

/// The database's password, random for every run.
static PASSWORD: LazyLock<String> = LazyLock::new(random_password);

fn random_password() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An empty database that opens fast.
fn empty() -> Database {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1 };
    Database::with_config(config)
}

fn bytes(database: &Database) -> Vec<u8> {
    let mut bytes = Vec::new();
    let key = DatabaseKey::new().with_password(&PASSWORD);
    database.save(&mut bytes, key).unwrap();
    bytes
}

fn parse(file: &[u8]) -> Result<OpenDatabase, Error> {
    OpenDatabase::parse(file, &PASSWORD, &Limits::default())
}

fn passkey_file(path: &Path) -> PasskeyFile {
    PasskeyFile::new(path, Zeroizing::new(PASSWORD.to_owned()))
}

/// A directory with an empty passkey database.
fn directory() -> (tempfile::TempDir, PasskeyFile) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("passkeys.kdbx");
    std::fs::write(&path, bytes(&empty())).unwrap();
    let file = passkey_file(&path);
    (directory, file)
}

fn new(website: &str) -> NewPasskey<'_> {
    NewPasskey {
        relying_party: website,
        user_handle: b"user 1",
        user_name: "Ada",
    }
}

/// The library's view of the file, to look at and change what the bridge wrote.
fn raw(directory: &tempfile::TempDir) -> Database {
    let file = std::fs::read(directory.path().join("passkeys.kdbx")).unwrap();
    Database::parse(&file, DatabaseKey::new().with_password(&PASSWORD)).unwrap()
}

fn authenticator_data(website: &str) -> Vec<u8> {
    let mut data = Sha256::digest(website.as_bytes()).to_vec();
    data.extend([0x1d, 0, 0, 0, 0]);
    data
}

/// Changes the one entry of a database with one passkey and says what the bridge makes of it.
fn with_changed_entry(change: impl FnOnce(&mut Entry)) -> Result<OpenDatabase, Error> {
    let (directory, file) = directory();
    file.add(&new(WEBSITE)).unwrap();
    let mut database = raw(&directory);
    let id = database.iter_all_entries().next().unwrap().id();
    change(&mut database.entry_mut(id).unwrap());
    parse(&bytes(&database))
}

/// P-03: see `docs/security/properties.md`.
#[test]
fn kpxc_credential_for_another_relying_party_is_never_returned() {
    let (_directory, file) = directory();
    let id = file.add(&new(WEBSITE)).unwrap().credential_id;
    let open = file.open().unwrap();
    assert_eq!(open.passkeys(WEBSITE).len(), 1);
    for other in ["example.com", "login.example.org", "Example.org", "org", ""] {
        assert_eq!(open.passkeys(other), []);
        assert_eq!(
            open.sign(other, &id, &authenticator_data(other), &HASH),
            Err(Error::NoSuchPasskey)
        );
        // The right name with the data of another website is refused as well.
        assert_eq!(
            open.sign(WEBSITE, &id, &authenticator_data(other), &HASH),
            Err(Error::BadRequest)
        );
        assert_eq!(file.delete(other, &id), Err(Error::NoSuchPasskey));
    }
}

/// P-10: see `docs/security/properties.md`.
#[test]
fn kpxc_bridge_never_gives_out_private_key_material() {
    let (directory, file) = directory();
    let created = file.add(&new(WEBSITE)).unwrap();
    let database = raw(&directory);
    let entry = database.iter_all_entries().next().unwrap();
    let pem = entry.get("KPEX_PASSKEY_PRIVATE_KEY_PEM").unwrap();
    assert!(entry.fields["KPEX_PASSKEY_PRIVATE_KEY_PEM"].is_protected());
    let line = pem.lines().nth(1).unwrap();

    let open = file.open().unwrap();
    let passkeys = open.passkeys(WEBSITE);
    let signature = open
        .sign(
            WEBSITE,
            &created.credential_id,
            &authenticator_data(WEBSITE),
            &HASH,
        )
        .unwrap();
    // A key text that is damaged reaches the parser of keys; the answer does not repeat it.
    let damaged = with_changed_entry(|entry| {
        entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY_PEM", pem.replace('M', "!"));
    })
    .unwrap();
    let refused = damaged.sign(WEBSITE, &[1], &authenticator_data(WEBSITE), &HASH);
    assert!(damaged.passkeys(WEBSITE).is_empty());

    let said = format!(
        "{file:?} {open:?} {passkeys:?} {created:?} {signature:?} {refused:?} {}",
        refused.clone().unwrap_err()
    );
    assert!(!said.contains(line));
    assert!(!said.contains("PRIVATE KEY"));
    assert!(!said.contains(PASSWORD.as_str()));
    let secret = {
        use p256::pkcs8::DecodePrivateKey;
        p256::SecretKey::from_pkcs8_pem(pem).unwrap().to_bytes()
    };
    let secret = format!("{:?}", secret.as_slice());
    assert!(!said.contains(secret.trim_matches(['[', ']'])));
}

/// P-23: see `docs/security/properties.md`.
#[test]
fn malformed_passkey_database_is_refused() {
    let (directory, file) = directory();
    file.add(&new(WEBSITE)).unwrap();
    let good = std::fs::read(directory.path().join("passkeys.kdbx")).unwrap();
    assert!(parse(&good).is_ok());

    for length in 0..good.len() {
        assert!(parse(&good[..length]).is_err(), "cut to {length} bytes");
    }
    for position in 0..good.len() {
        let mut altered = good.clone();
        altered[position] ^= 0x41;
        assert!(parse(&altered).is_err(), "byte {position} altered");
    }
    assert_eq!(
        OpenDatabase::parse(&good, &random_password(), &Limits::default()).unwrap_err(),
        Error::WrongPassword
    );
    assert_eq!(
        parse(b"not a database at all").unwrap_err(),
        Error::Malformed
    );
    // KDBX 3.1, which older KeePass programs write.
    let mut old = good;
    old[8..12].copy_from_slice(&[1, 0, 3, 0]);
    assert_eq!(parse(&old).unwrap_err(), Error::NotKdbx4);
}

/// P-79: see `docs/security/properties.md`.
#[test]
fn passkey_database_with_anything_else_in_it_is_refused() {
    let refused = |result: Result<OpenDatabase, Error>, what: &str| {
        assert_eq!(result.unwrap_err(), Error::NotOnlyPasskeys, "{what}");
    };
    let mut login = empty();
    login
        .root_mut()
        .add_entry()
        .set_unprotected(fields::TITLE, "Bank");
    refused(parse(&bytes(&login)), "an entry without a passkey");

    for (name, value) in [
        (fields::PASSWORD, Value::protected("hunter2")),
        (fields::PASSWORD, Value::unprotected("hunter2")),
        (fields::OTP, Value::unprotected("otpauth://totp/x?secret=A")),
        ("TOTP Seed", Value::protected("ABCDEFGH")),
    ] {
        let result = with_changed_entry(|entry| entry.set(name, value));
        refused(result, name);
    }
    for name in ["PRIVATE_KEY_PEM", "RELYING_PARTY", "CREDENTIAL_ID"] {
        let name = format!("KPEX_PASSKEY_{name}");
        refused(
            with_changed_entry(|entry| entry.set_protected(&name, "")),
            &name,
        );
    }
    let result = with_changed_entry(|entry| {
        let mut older = entry.clone();
        older.set_protected(fields::PASSWORD, "hunter2");
        entry.history.get_or_insert_default().add_entry(older);
    });
    refused(result, "a password in an older version");

    let (directory, file) = directory();
    file.add(&new(WEBSITE)).unwrap();
    let mut database = raw(&directory);
    let id = database.iter_all_entries().next().unwrap().id();
    let mut entry = database.entry_mut(id).unwrap();
    entry.add_attachment("keys.txt", Value::unprotected(vec![1]));
    refused(parse(&bytes(&database)), "an attached file");

    // An ordinary note and an empty password, which KeePassXC writes, are no secrets.
    assert!(with_changed_entry(|entry| {
        entry.set_unprotected(fields::NOTES, "my phone made this");
        entry.set_protected(fields::PASSWORD, "");
    })
    .is_ok());
}

/// P-80: see `docs/security/properties.md`.
#[test]
fn signing_never_writes_the_passkey_database() {
    let (directory, file) = directory();
    let created = file.add(&new(WEBSITE)).unwrap();
    let path = directory.path().join("passkeys.kdbx");
    let before = std::fs::read(&path).unwrap();
    // Neither the file nor its directory can be written now.
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o400)).unwrap();
    std::fs::set_permissions(directory.path(), PermissionsExt::from_mode(0o500)).unwrap();

    let data = authenticator_data(WEBSITE);
    let open = file.open().unwrap();
    let signature = open.sign(WEBSITE, &created.credential_id, &data, &HASH);

    std::fs::set_permissions(directory.path(), PermissionsExt::from_mode(0o700)).unwrap();
    let signature = Signature::from_der(&signature.unwrap()).unwrap();
    let key = VerifyingKey::from_sec1_bytes(&created.public_key).unwrap();
    key.verify(&[&data[..], &HASH].concat(), &signature)
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// The file a person without one gets: private to its owner, and never in place of another file.
#[test]
fn a_new_passkey_database_is_private_and_replaces_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("passkeys.kdbx");
    let file = passkey_file(&path);
    file.create().unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(file.open().unwrap().passkeys(WEBSITE).is_empty());

    let before = std::fs::read(&path).unwrap();
    let exists = Error::Write(std::io::ErrorKind::AlreadyExists);
    assert_eq!(file.create(), Err(exists));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// What the bridge writes is what KeePassXC 2.8.0 writes for a passkey (`addPasskeyToGroup`).
#[test]
fn a_new_passkey_has_the_fields_keepassxc_looks_for() {
    let (directory, file) = directory();
    let request = NewPasskey {
        user_name: "Ada\u{1}\nL. <&> \u{1f511}",
        ..new(WEBSITE)
    };
    let created = file.add(&request).unwrap();
    assert_eq!(created.credential_id.len(), 32);

    let database = raw(&directory);
    let entry = database.iter_all_entries().next().unwrap();
    assert_eq!(entry.get_url(), Some("https://example.org"));
    assert_eq!(entry.get("KPEX_PASSKEY_RELYING_PARTY"), Some(WEBSITE));
    assert_eq!(entry.get("KPEX_PASSKEY_USER_HANDLE"), Some("dXNlciAx"));
    assert_eq!(entry.get("KPEX_PASSKEY_FLAG_BE"), Some("1"));
    assert_eq!(entry.get("KPEX_PASSKEY_FLAG_BS"), Some("1"));
    assert_eq!(entry.tags, ["Passkey"]);

    let passkeys = file.open().unwrap().passkeys(WEBSITE);
    assert_eq!(passkeys[0].user_name, "Ada  L. <&> \u{1f511}");
    assert_eq!(passkeys[0].user_handle, b"user 1");
    assert_eq!(passkeys[0].credential_id, created.credential_id);
}

/// Found by the fuzz target `round_trip`: a name of spaces only did not read back, so the passkey
/// was refused.
#[test]
fn an_account_name_of_spaces_is_stored_as_no_name() {
    let (_directory, file) = directory();
    let request = NewPasskey {
        user_name: " \n ",
        ..new(WEBSITE)
    };
    file.add(&request).unwrap();
    assert_eq!(file.open().unwrap().passkeys(WEBSITE)[0].user_name, "");
}

/// A passkey the person deleted in KeePassXC lies in the recycle bin; it must not sign any more.
#[test]
fn a_passkey_in_the_recycle_bin_is_not_served() {
    let (directory, file) = directory();
    let id = file.add(&new(WEBSITE)).unwrap().credential_id;
    let mut database = raw(&directory);
    let bin = database.root_mut().add_group().id();
    let inner = database.group_mut(bin).unwrap().add_group().id();
    database.meta.recyclebin_uuid = Some(bin.uuid());
    let entry = database.iter_all_entries().next().unwrap().id();
    database.entry_mut(entry).unwrap().move_to(inner).unwrap();
    let open = parse(&bytes(&database)).unwrap();
    assert!(open.passkeys(WEBSITE).is_empty());
    assert_eq!(
        open.sign(WEBSITE, &id, &authenticator_data(WEBSITE), &HASH),
        Err(Error::NoSuchPasskey)
    );
}

/// Passkeys of older KeePassXC versions: another name for the credential ID, and no flags, which
/// KeePassXC takes as set.
#[test]
fn a_passkey_of_an_older_keepassxc_is_served() {
    let open = with_changed_entry(|entry| {
        entry.fields.remove("KPEX_PASSKEY_CREDENTIAL_ID");
        entry.fields.remove("KPEX_PASSKEY_FLAG_BE");
        entry.set_unprotected("KPEX_PASSKEY_FLAG_BS", "0");
        entry.set_protected("KPEX_PASSKEY_GENERATED_USER_ID", "AQID");
    })
    .unwrap();
    let passkeys = open.passkeys(WEBSITE);
    assert_eq!(passkeys[0].credential_id, [1, 2, 3]);
    assert!(passkeys[0].backup_eligible);
    assert!(!passkeys[0].backup_state);
}

/// Deleting removes the one passkey and leaves the others and the file's permissions as they were.
#[test]
fn deleting_a_passkey_keeps_the_others() {
    let (directory, file) = directory();
    let first = file.add(&new(WEBSITE)).unwrap().credential_id;
    let second = file.add(&new(WEBSITE)).unwrap().credential_id;
    let path = directory.path().join("passkeys.kdbx");
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o640)).unwrap();
    file.delete(WEBSITE, &first).unwrap();
    let left = file.open().unwrap().passkeys(WEBSITE);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].credential_id, second);
    assert_eq!(raw(&directory).deleted_objects.len(), 1);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
    assert_eq!(file.delete(WEBSITE, &first), Err(Error::NoSuchPasskey));
}

/// Requests no website can make do not reach the file.
#[test]
fn a_passkey_for_an_impossible_request_is_not_made() {
    let (_directory, file) = directory();
    for website in ["", "example org", "ex\u{0}ample.org", "b\u{fc}cher.example"] {
        assert_eq!(file.add(&new(website)), Err(Error::BadRequest));
    }
    for user_handle in [&[][..], &[1; 65]] {
        let request = NewPasskey {
            user_handle,
            ..new(WEBSITE)
        };
        assert_eq!(file.add(&request), Err(Error::BadRequest));
    }
}

/// P-24: the bridge, started here without its AppArmor profile, refuses to start and says why, before
/// it reads the request that waits for it.
#[test]
fn kpxc_bridge_refuses_to_start_without_enforced_apparmor_profile() {
    let (mut agent, bridge) = std::os::unix::net::UnixStream::pair().unwrap();
    agent.write_all(b"a request").unwrap();
    let waiting = bridge.try_clone().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_linuxhello-kpxc-bridge"))
        .env_clear()
        .env("HOME", "/nonexistent")
        .stdin(std::os::fd::OwnedFd::from(bridge))
        .output()
        .expect("run the bridge");
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("refusing to start") && said.contains("AppArmor"),
        "{said}"
    );
    let mut unread = [0; 9];
    (&waiting).read_exact(&mut unread).unwrap();
    assert_eq!(&unread, b"a request");
}
