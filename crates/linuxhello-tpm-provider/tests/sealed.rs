//! The password of the passkey file, sealed under the root key, against a software TPM (ADR-0035,
//! amendment of 2026-12-22; #673): the PIN gives it back, a fingerprint or face match does so only
//! in the unlock window, and nothing else does (P-83).
//!
//! Each test starts its own swtpm with an empty state. Without `swtpm` the tests say so and return;
//! set `LH_REQUIRE_SWTPM=1` (CI does) to make its absence a failure. There is no hardware TPM here:
//! what a real chip does is not tested.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use linuxhello_tpm_provider::keys::{Blobs, Tpm, TpmError, Unlock, AUTH_BYTES};
use linuxhello_tpm_provider::testing::{open_when_ready, SoftTpm};
use linuxhello_tpm_provider::wire::{Password, MAX_PASSWORD};
use zeroize::Zeroizing;

const PIN: [u8; AUTH_BYTES] = [0x11; AUTH_BYTES];
const WRONG: [u8; AUTH_BYTES] = [0x22; AUTH_BYTES];
const AGENT: [u8; AUTH_BYTES] = [0x33; AUTH_BYTES];
const NEW_PIN: [u8; AUTH_BYTES] = [0x44; AUTH_BYTES];

/// The password in these tests, unless one says otherwise.
const SECRET: &[u8] = b"correct horse battery staple";

fn password(bytes: &[u8]) -> Password {
    Password::new(Zeroizing::new(bytes.to_vec())).expect("a password of a length the TPM seals")
}

/// What an unsealing gave, as bytes a test may compare: [`Password`] has no `Debug` on purpose.
fn given(outcome: Result<Option<Password>, TpmError>) -> Result<Option<Vec<u8>>, TpmError> {
    outcome.map(|p| p.map(|p| p.as_bytes().to_vec()))
}

/// A user enrolled with the match branch, the Agent's key, and [`SECRET`] sealed for them. The
/// enrolment leaves the unlock window open.
struct User {
    root: Blobs,
    unlock: Unlock,
    agent: Blobs,
    sealed: Blobs,
}

fn enrolled(tpm: &mut Tpm) -> User {
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    let sealed = tpm
        .seal_password(&root, Some(&unlock), &PIN, &password(SECRET))
        .unwrap()
        .expect("the right PIN seals");
    User {
        root,
        unlock,
        agent,
        sealed,
    }
}

impl User {
    fn by_pin(&self, tpm: &mut Tpm, pin: &[u8; AUTH_BYTES]) -> Result<Option<Vec<u8>>, TpmError> {
        given(tpm.unseal_password(&self.root, Some(&self.unlock), pin, &self.sealed))
    }

    fn by_match(&self, tpm: &mut Tpm) -> Result<Option<Vec<u8>>, TpmError> {
        given(tpm.unseal_password_by_match(
            &self.root,
            &self.unlock,
            &self.agent,
            &AGENT,
            &self.sealed,
        ))
    }
}

/// P-83: see `docs/security/properties.md`.
#[test]
fn the_passkey_database_password_opens_only_with_the_pin_or_in_the_window() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let user = enrolled(&mut tpm);
    let secret = Ok(Some(SECRET.to_vec()));

    // In the window: the PIN and a match.
    assert_eq!(user.by_pin(&mut tpm, &PIN), secret);
    assert_eq!(user.by_match(&mut tpm), secret);
    // After a lock: the PIN only, and asking with a match counts nothing.
    tpm.close_window(&user.root, &user.unlock, &user.agent, &AGENT)
        .unwrap();
    let (before, _) = tpm.counters().unwrap();
    assert_eq!(user.by_match(&mut tpm), Ok(None), "a match after a lock");
    assert_eq!(tpm.counters().unwrap().0, before);
    assert_eq!(user.by_pin(&mut tpm, &PIN), secret);
    // The PIN opens the file's password for one request, not the window.
    assert_eq!(user.by_match(&mut tpm), Ok(None));
    // A wrong PIN gives nothing and counts in the TPM's lockout.
    assert_eq!(user.by_pin(&mut tpm, &WRONG), Ok(None));
    assert_eq!(tpm.counters().unwrap().0, before + 1);
    // The window opened, and then a restart.
    assert_eq!(tpm.open_window(&user.root, &user.unlock, &PIN), Ok(true));
    assert_eq!(user.by_match(&mut tpm), secret);
    drop(tpm);
    soft.reboot();
    let mut tpm = soft.open();
    assert_eq!(user.by_match(&mut tpm), Ok(None), "a match after a restart");
    assert_eq!(user.by_pin(&mut tpm, &PIN), secret);
}

#[test]
fn a_wrong_pin_seals_nothing_and_counts() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&PIN).unwrap();
    let (before, _) = tpm.counters().unwrap();
    assert_eq!(
        tpm.seal_password(&root, None, &WRONG, &password(SECRET)),
        Ok(None)
    );
    assert_eq!(tpm.counters().unwrap().0, before + 1);
}

#[test]
fn another_persons_root_key_does_not_open_the_password() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let anna = enrolled(&mut tpm);
    let ben = enrolled(&mut tpm);
    let crossed = User {
        sealed: anna.sealed,
        ..ben
    };
    assert!(crossed.by_pin(&mut tpm, &PIN).is_err());
    assert!(crossed.by_match(&mut tpm).is_err());
}

#[test]
fn a_root_key_without_the_match_branch_gives_no_password_by_match() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let mut user = enrolled(&mut tpm);
    user.root = tpm.enrol(&PIN).unwrap();
    user.sealed = tpm
        .seal_password(&user.root, None, &PIN, &password(SECRET))
        .unwrap()
        .unwrap();
    assert_eq!(user.by_pin(&mut tpm, &PIN), Ok(Some(SECRET.to_vec())));
    assert!(user.by_match(&mut tpm).is_err());
}

#[test]
fn a_pin_change_keeps_the_password_for_the_new_pin_only() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let mut user = enrolled(&mut tpm);
    let (root, unlock) = tpm
        .change_pin(&user.root, &user.unlock, &PIN, &NEW_PIN)
        .unwrap();
    user.root = root;
    user.unlock = unlock;
    assert_eq!(user.by_pin(&mut tpm, &NEW_PIN), Ok(Some(SECRET.to_vec())));
    assert_eq!(user.by_pin(&mut tpm, &PIN), Ok(None), "the old PIN");
    assert_eq!(user.by_match(&mut tpm), Ok(Some(SECRET.to_vec())));
}

#[test]
fn a_password_of_128_bytes_is_kept_and_a_longer_or_empty_one_never_reaches_the_tpm() {
    assert!(Password::new(Zeroizing::new(Vec::new())).is_none());
    assert!(Password::new(Zeroizing::new(vec![b'x'; MAX_PASSWORD + 1])).is_none());
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&PIN).unwrap();
    for length in [1, MAX_PASSWORD] {
        let bytes: Vec<u8> = (0..length).map(|n| n as u8).collect();
        let sealed = tpm
            .seal_password(&root, None, &PIN, &password(&bytes))
            .unwrap()
            .unwrap();
        assert_eq!(
            given(tpm.unseal_password(&root, None, &PIN, &sealed)),
            Ok(Some(bytes)),
            "{length} bytes"
        );
    }
}

#[test]
fn a_key_that_is_not_a_sealed_password_is_refused() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let mut user = enrolled(&mut tpm);
    let passkey = tpm
        .make_credential(&user.root, Some(&user.unlock), &PIN, None, &[1; 32])
        .unwrap()
        .unwrap();
    for other in [passkey.site_key, passkey.key, user.root.clone()] {
        user.sealed = other;
        // The provider's own refusal, before the TPM is asked: the TPM would refuse these too, but
        // only once the root key is open.
        let refused = Err(TpmError::Failed(
            "the sealed password is not one this provider made".to_string(),
        ));
        assert_eq!(user.by_pin(&mut tpm, &PIN), refused);
        assert_eq!(user.by_match(&mut tpm), refused);
    }
}

/// Copies `from` to `to` until either ends, and keeps every byte in `log`.
fn copy(mut from: TcpStream, mut to: TcpStream, log: Arc<Mutex<Vec<u8>>>) {
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        while let Ok(n) = from.read(&mut buffer) {
            // Kept before it is passed on, so the test cannot read the log too early.
            log.lock().unwrap().extend_from_slice(&buffer[..n]);
            if n == 0 || to.write_all(&buffer[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(std::net::Shutdown::Both);
    });
}

/// A proxy in front of `soft` that keeps every byte in both directions: its TCTI and the log.
fn listened(soft: &SoftTpm) -> (String, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let (data, control) = loop {
        let data = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = data.local_addr().unwrap().port();
        if let Ok(control) = TcpListener::bind(("127.0.0.1", port + 1)) {
            break (data, control);
        }
    };
    let port = data.local_addr().unwrap().port();
    for (listener, target) in [(data, soft.port), (control, soft.port + 1)] {
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let Ok(server) = TcpStream::connect(("127.0.0.1", target)) else {
                    continue;
                };
                let (c, s) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                copy(client, server, Arc::clone(&log));
                copy(s, c, Arc::clone(&log));
            }
        });
    }
    (format!("swtpm:host=127.0.0.1,port={port}"), log)
}

#[test]
fn the_password_never_crosses_the_tpm_interface_in_clear() {
    // ADR-0021, decision 3: the sessions encrypt it on the way in and on the way out.
    let Some(soft) = SoftTpm::start() else { return };
    let (tcti, log) = listened(&soft);
    let mut tpm = open_when_ready(&tcti);
    let user = enrolled(&mut tpm);
    assert_eq!(user.by_pin(&mut tpm, &PIN), Ok(Some(SECRET.to_vec())));
    assert_eq!(user.by_match(&mut tpm), Ok(Some(SECRET.to_vec())));
    // A copy, not the lock: a failed assertion that held it would stop the proxy, and the closing
    // `Tpm` would then wait for it for ever.
    let log = log.lock().unwrap().clone();
    let saw = |needle: &[u8]| log.windows(needle.len()).any(|part| part == needle);
    // The control: the public part of the sealed copy does cross in clear, both when it is made
    // (the TPM's answer) and when it is loaded, so the log holds what was said.
    assert!(saw(&user.sealed.public), "the log missed the conversation");
    assert!(!saw(SECRET), "the password crossed in clear");
}
