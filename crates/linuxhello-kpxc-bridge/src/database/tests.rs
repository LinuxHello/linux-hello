//! Tests that need the inside of the module: the moment between reading and replacing the file, and
//! the header that is read before the password.

use std::sync::LazyLock;

use super::*;

/// The database's password, random for every run.
static PASSWORD: LazyLock<String> = LazyLock::new(random_password);

fn random_password() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A directory with a passkey database that opens fast.
fn database() -> (tempfile::TempDir, PasskeyFile) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("passkeys.kdbx");
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1 };
    let file = PasskeyFile::new(&path, Zeroizing::new(PASSWORD.to_owned()));
    let new = file.write_beside(&Database::with_config(config)).unwrap();
    new.persist(&path).unwrap();
    (directory, file)
}

fn passkey(user: &str) -> NewPasskey<'_> {
    NewPasskey {
        relying_party: "example.org",
        user_handle: user.as_bytes(),
        user_name: user,
    }
}

fn users(file: &PasskeyFile) -> Vec<String> {
    let mut users: Vec<_> = file
        .open()
        .unwrap()
        .passkeys("example.org")
        .into_iter()
        .map(|p| p.user_name)
        .collect();
    users.sort();
    users
}

/// P-81.
#[test]
fn a_passkey_written_by_another_program_meanwhile_is_kept() {
    let (_directory, file) = database();
    let mut others = vec!["other"];
    file.add_with(&passkey("mine"), || {
        if let Some(user) = others.pop() {
            file.add(&passkey(user)).unwrap();
        }
    })
    .unwrap();
    assert_eq!(users(&file), ["mine", "other"]);
}

/// P-81.
#[test]
fn a_file_that_changes_at_every_attempt_is_left_alone() {
    let (directory, file) = database();
    let mut writes = 0;
    let result = file.add_with(&passkey("mine"), || {
        writes += 1;
        file.add(&passkey(&format!("other{writes}"))).unwrap();
    });
    assert_eq!(result, Err(Error::KeepsChanging));
    assert_eq!(writes, ATTEMPTS);
    assert_eq!(users(&file).len(), ATTEMPTS);
    assert!(!users(&file).contains(&"mine".to_owned()));
    // No half-written file stays behind.
    assert_eq!(directory.path().read_dir().unwrap().count(), 1);
}

/// One header field.
fn header_field(kind: u8, value: &[u8]) -> Vec<u8> {
    let length = u32::try_from(value.len()).unwrap().to_le_bytes();
    [&[kind], &length[..], value].concat()
}

/// Two checksums and the last block, which is empty: a file without content.
const NO_CONTENT: [u8; 100] = [0; 100];

/// A KDBX 4 file with these key derivation settings and no content.
fn header_with(settings: &[(u8, &str, &[u8])]) -> Vec<u8> {
    let mut dictionary = vec![0, 1];
    for (kind, key, value) in settings {
        dictionary.extend(header_field(*kind, key.as_bytes()));
        dictionary.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
        dictionary.extend(*value);
    }
    dictionary.push(0);
    let mut file = vec![
        0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x04, 0x00,
    ];
    file.extend(header_field(11, &dictionary));
    file.extend(header_field(0, b"\r\n\r\n"));
    file.extend(NO_CONTENT);
    file
}

/// P-23.
#[test]
fn a_file_that_asks_for_too_much_memory_or_time_is_refused_before_the_work() {
    let gib = 1_u64 << 30;
    let check =
        |settings: &[(u8, &str, &[u8])]| header::check(&header_with(settings), &Limits::default());
    let argon2 = |memory: u64, passes: u64| {
        check(&[
            (5, "M", &memory.to_le_bytes()),
            (5, "I", &passes.to_le_bytes()),
        ])
    };
    assert_eq!(argon2(64 << 20, 10), Ok(()));
    assert_eq!(argon2(gib, 64), Ok(()));
    let refused = Err(Error::KeyDerivationTooExpensive);
    assert_eq!(argon2(gib + 1, 1), refused);
    assert_eq!(argon2(gib, 65), refused);
    assert_eq!(argon2(1024, u64::MAX), refused);
    assert_eq!(check(&[(4, "P", &65_u32.to_le_bytes())]), refused);
    assert_eq!(
        check(&[(5, "R", &1_000_000_001_u64.to_le_bytes())]),
        refused
    );
    // The first of two settings with the same name counts as well.
    let twice: [(u8, &str, &[u8]); 2] = [(5, "M", &[0xff; 8]), (5, "M", &[0; 8])];
    assert_eq!(check(&twice), refused);
}

/// P-23. The `keepass` library panics on these.
#[test]
fn a_header_number_that_is_too_short_is_refused() {
    let check = |file: &[u8]| header::check(file, &Limits::default());
    assert_eq!(
        check(&header_with(&[(5, "M", &[1, 2, 3])])),
        Err(Error::Malformed)
    );
    let mut file = header_with(&[]);
    file.truncate(12);
    file.extend(header_field(3, &[1]));
    file.extend(header_field(0, &[]));
    file.extend(NO_CONTENT);
    assert_eq!(check(&file), Err(Error::Malformed));
}

/// P-23. The library accepts a file without its last block.
#[test]
fn a_file_without_its_end_or_with_bytes_behind_it_is_refused() {
    let whole = header_with(&[]);
    let check = |file: &[u8]| header::check(file, &Limits::default());
    assert_eq!(check(&whole), Ok(()));
    assert_eq!(check(&whole[..whole.len() - 36]), Err(Error::Malformed));
    assert_eq!(check(&[&whole[..], &[0]].concat()), Err(Error::Malformed));
}

#[test]
fn a_date_of_the_file_becomes_seconds_since_the_epoch() {
    for (date, time, expected) in [
        ([1970, 1, 1], [0, 0, 0], 0),
        ([1970, 1, 2], [0, 0, 1], 86_401),
        ([2000, 2, 29], [12, 0, 0], 951_825_600),
        ([2000, 3, 1], [0, 0, 0], 951_868_800),
        ([2026, 12, 23], [13, 50, 7], 1_798_033_807),
        ([2100, 3, 1], [0, 0, 0], 4_107_542_400),
        ([1969, 12, 31], [23, 59, 59], 0),
        ([1, 1, 1], [0, 0, 0], 0),
    ] {
        assert_eq!(unix_seconds(date, time), expected, "{date:?} {time:?}");
    }
}
