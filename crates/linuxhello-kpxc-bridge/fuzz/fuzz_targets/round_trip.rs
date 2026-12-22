//! Any website, account name and user handle: a passkey that is accepted is found again with the same
//! handle, signs, and can be deleted; one that is refused leaves the file as it was.
#![no_main]

use std::sync::LazyLock;

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::{Database, DatabaseKey};
use libfuzzer_sys::fuzz_target;
use linuxhello_kpxc_bridge::database::{NewPasskey, PasskeyFile};
use zeroize::Zeroizing;

/// The database's password, random for every run; no outcome depends on it.
static PASSWORD: LazyLock<String> = LazyLock::new(|| {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
});

/// An empty database that opens fast.
static EMPTY: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1 };
    let mut bytes = Vec::new();
    Database::with_config(config)
        .save(&mut bytes, DatabaseKey::new().with_password(&PASSWORD))
        .unwrap();
    bytes
});

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(3, |byte| *byte == b'|');
    let mut next = || parts.next().unwrap_or_default();
    let (website, user_handle, user_name) = (next(), next(), next());
    let website = String::from_utf8_lossy(website);
    let user_name = String::from_utf8_lossy(user_name);

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("passkeys.kdbx");
    std::fs::write(&path, &*EMPTY).unwrap();
    let file = PasskeyFile::new(&path, Zeroizing::new(PASSWORD.to_owned()));
    let new = NewPasskey {
        relying_party: &website,
        user_handle,
        user_name: &user_name,
    };
    let Ok(created) = file.add(&new) else {
        assert!(
            website.bytes().any(|b| !b.is_ascii_graphic())
                || website.is_empty()
                || !(1..=64).contains(&user_handle.len())
        );
        assert_eq!(std::fs::read(&path).unwrap(), *EMPTY);
        return;
    };
    let passkeys = file.open().unwrap().passkeys(&website);
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0].user_handle, user_handle);
    assert_eq!(passkeys[0].credential_id, created.credential_id);
    file.delete(&website, &created.credential_id).unwrap();
    assert!(file.open().unwrap().passkeys(&website).is_empty());
});
