//! The PIN verifier on a real stack: the Agent's stretching and record, the provider over its socket,
//! and a software TPM 2.0 behind it. Without `swtpm` the tests say so and return; with
//! `EK_REQUIRE_SWTPM=1` its absence is a failure.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use eggkeep_agent::methods::pin::enrol::{PasskeyFiles, PinEnrolment};
use eggkeep_agent::methods::pin::tpm::{EnrolError, TpmVerifier};
use eggkeep_agent::methods::pin::{KeyProbe, PinInbox, PinMethod, PinVerifier, VerifyError};
use eggkeep_agent::orchestrator::{Cancel, Method, MethodEnd};
use eggkeep_agent::passkey::portable::{PortablePasskeys, Renewal};
use eggkeep_agent::passkey::TpmKeys;
use eggkeep_agent::pinkdf::Params;
use eggkeep_agent::pinlock::service::{Limits, PinLockService};
use eggkeep_agent::pinlock::store::PinLockFile;
use eggkeep_agent::pinlock::{EarlyEnd, Pause};
use eggkeep_agent::pinrecord::{PinRecordStore, RecordError};
use eggkeep_agent::pinsocket::PinTarget;
use eggkeep_kpxc_bridge::wire::{encode_answer, Answer, Named, MAX_ANSWER};
use eggkeep_tpm_provider::client::TpmClient;
use eggkeep_tpm_provider::server::Server;
use eggkeep_tpm_provider::testing::SoftTpm;
use eggkeep_tpm_provider::wire::Password;
use zeroize::Zeroizing;

/// The user id of this test: "the Agent", who owns every file.
fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// The group id of this test, which stands for the Agent's group.
fn my_gid() -> u32 {
    std::fs::metadata("/proc/self").unwrap().gid()
}

/// A provider on a thread over a software TPM, and a verifier of this test's "Agent" that uses it.
struct Stack {
    verifier: TpmVerifier,
    records: PathBuf,
    /// The provider's socket.
    socket: PathBuf,
    _soft: SoftTpm,
    _dir: tempfile::TempDir,
    _stop: mpsc::Sender<()>,
    _server: std::thread::JoinHandle<()>,
}

fn stack() -> Option<Stack> {
    let soft = SoftTpm::start()?;
    let dir = private_tempdir();
    let socket = dir.path().join("tpm.sock");
    let records = dir.path().join("users");
    let (stop, server) = serve(&soft, &socket);
    let verifier =
        TpmVerifier::new(PinRecordStore::new(&records, me()), &socket).with_params(Params::MINIMUM);
    Some(Stack {
        verifier,
        records,
        socket,
        _soft: soft,
        _dir: dir,
        _stop: stop,
        _server: server,
    })
}

/// The provider at `socket` on the TPM `soft`, until the sender is dropped.
fn serve(
    soft: &SoftTpm,
    socket: &std::path::Path,
) -> (mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let mut server = Server::bind(socket, me(), me(), my_gid(), soft.open()).unwrap();
    let (stop, stopped) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
            let _ = server.serve_one();
        }
    });
    (stop, thread)
}

/// The same stack after a restart of the machine: the TPM started again, and so did the provider.
fn restarted(mut s: Stack) -> Stack {
    let (never, _) = mpsc::channel();
    drop(std::mem::replace(&mut s._stop, never));
    // Wakes the provider from its wait, so that it sees the end and lets go of the TPM.
    drop(std::os::unix::net::UnixStream::connect(&s.socket));
    let ended = std::mem::replace(&mut s._server, std::thread::spawn(|| {}));
    ended.join().unwrap();
    s._soft.reboot();
    let _ = std::fs::remove_file(&s.socket);
    let (stop, server) = serve(&s._soft, &s.socket);
    s._stop = stop;
    s._server = server;
    s
}

#[test]
fn a_pin_is_set_and_then_checked_by_the_tpm() {
    let Some(s) = stack() else { return };
    assert!(!s.verifier.available(1000), "no PIN yet");
    assert_eq!(s.verifier.verify(1000, b"1234"), Err(VerifyError));
    s.verifier.enrol(1000, b"1234").unwrap();
    assert!(s.verifier.available(1000));
    assert_eq!(s.verifier.verify(1000, b"1234"), Ok(true));
    assert_eq!(s.verifier.verify(1000, b"1235"), Ok(false));
    assert_eq!(
        s.verifier.verify(1000, b"1234"),
        Ok(true),
        "a wrong try changes nothing"
    );
    // Another user has no PIN, and this one's does not open for them.
    assert!(!s.verifier.available(1001));
    assert_eq!(s.verifier.verify(1001, b"1234"), Err(VerifyError));
}

#[test]
fn the_same_pin_typed_in_another_form_is_the_same_pin() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, "１２３４".as_bytes()).unwrap();
    assert_eq!(s.verifier.verify(1000, b"1234"), Ok(true));
}

#[test]
fn the_record_holds_a_salt_and_no_pin() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"hunter22").unwrap();
    let path = s.records.join("1000").join("pin-root.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("hunter22"));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Two users with the same PIN get different salts and different blobs.
    s.verifier.enrol(1001, b"hunter22").unwrap();
    let other = std::fs::read_to_string(s.records.join("1001").join("pin-root.toml")).unwrap();
    let salt = |t: &str| {
        t.lines()
            .find(|l| l.starts_with("salt"))
            .unwrap()
            .to_string()
    };
    assert_ne!(salt(&text), salt(&other));
}

#[test]
fn a_second_enrolment_is_refused_and_changes_nothing() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    assert_eq!(
        s.verifier.enrol(1000, b"9999"),
        Err(EnrolError::AlreadyEnrolled)
    );
    assert_eq!(s.verifier.verify(1000, b"1234"), Ok(true));
    assert_eq!(s.verifier.verify(1000, b"9999"), Ok(false));
}

#[test]
fn a_pin_that_cannot_be_stretched_is_refused_before_anything_is_written() {
    let Some(s) = stack() else { return };
    assert!(matches!(
        s.verifier.enrol(1000, b""),
        Err(EnrolError::BadPin(_))
    ));
    assert!(matches!(
        s.verifier.enrol(1000, &[0xff, 0xfe]),
        Err(EnrolError::BadPin(_))
    ));
    assert!(!s.verifier.available(1000));
    assert!(!s.records.join("1000").join("pin-root.toml").exists());
}

#[test]
fn the_pin_changes_in_place_with_a_new_salt() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"old-pin").unwrap();
    let path = s.records.join("1000").join("pin-root.toml");
    let before = std::fs::read_to_string(&path).unwrap();
    s.verifier
        .change_pin(1000, b"old-pin", b"new-pin", 0)
        .unwrap();
    assert_eq!(s.verifier.verify(1000, b"new-pin"), Ok(true));
    assert_eq!(s.verifier.verify(1000, b"old-pin"), Ok(false));
    assert_ne!(
        std::fs::read_to_string(&path).unwrap(),
        before,
        "a new salt and new blobs"
    );
}

#[test]
fn a_wrong_current_pin_changes_nothing() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"old-pin").unwrap();
    let path = s.records.join("1000").join("pin-root.toml");
    let before = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        s.verifier.change_pin(1000, b"not-it", b"new-pin", 0),
        Err(EnrolError::WrongPin)
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    assert_eq!(s.verifier.verify(1000, b"old-pin"), Ok(true));
    assert_eq!(
        s.verifier.change_pin(1001, b"x", b"y", 0),
        Err(EnrolError::NotEnrolled)
    );
}

#[test]
fn a_record_that_cannot_be_trusted_is_never_replaced_or_used() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    let path = s.records.join("1000").join("pin-root.toml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!s.verifier.available(1000));
    assert_eq!(s.verifier.verify(1000, b"1234"), Err(VerifyError));
    assert_eq!(s.verifier.enrol(1000, b"1234"), Err(EnrolError::Record));
    assert_eq!(
        s.verifier.change_pin(1000, b"1234", b"5678", 0),
        Err(EnrolError::Record)
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644,
        "untouched"
    );
}

#[test]
fn a_provider_that_is_not_there_is_not_a_wrong_pin() {
    let dir = private_tempdir();
    let verifier = TpmVerifier::new(
        PinRecordStore::new(dir.path().join("users"), me()),
        dir.path().join("none.sock"),
    )
    .with_params(Params::MINIMUM);
    assert!(matches!(
        verifier.enrol(1000, b"1234"),
        Err(EnrolError::Tpm(_))
    ));
    assert!(!verifier.available(1000), "no record was written");
}

#[test]
fn a_provider_that_goes_away_is_not_a_wrong_pin_when_a_pin_is_checked() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    // The same records, with nobody behind the socket.
    let dir = private_tempdir();
    let down = TpmVerifier::new(
        PinRecordStore::new(&s.records, me()),
        dir.path().join("none.sock"),
    )
    .with_params(Params::MINIMUM);
    assert!(down.available(1000), "the record is there");
    // Neither right nor wrong: the PIN lock must not count it.
    assert_eq!(down.verify(1000, b"1234"), Err(VerifyError));
    assert_eq!(down.verify(1000, b"wrong"), Err(VerifyError));
}

#[test]
fn a_change_with_no_provider_is_not_a_wrong_pin() {
    // R-18, #360: with the default history of zero the change went straight to the TPM, and the
    // client's answer for a missing provider was read as a wrong current PIN, which counts.
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    let dir = private_tempdir();
    let down = TpmVerifier::new(
        PinRecordStore::new(&s.records, me()),
        dir.path().join("none.sock"),
    )
    .with_params(Params::MINIMUM);
    for pin in [&b"1234"[..], b"wrong"] {
        assert!(
            matches!(
                down.change_pin(1000, pin, b"5678", 0),
                Err(EnrolError::Tpm(_))
            ),
            "{pin:?}: a provider that is down is a fault, not a wrong PIN"
        );
    }
    // The control: with the provider back, a wrong current PIN is a wrong PIN.
    assert_eq!(
        s.verifier.change_pin(1000, b"wrong", b"5678", 0),
        Err(EnrolError::WrongPin)
    );
}

/// The record as text, for what a test must not find in it.
fn record_text(s: &Stack) -> String {
    std::fs::read_to_string(s.records.join("1000").join("pin-root.toml")).unwrap()
}

#[test]
fn a_replaced_pin_cannot_be_used_again_within_the_history() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 2)
        .unwrap();
    s.verifier
        .change_pin(1000, b"pin-two", b"pin-three", 2)
        .unwrap();
    // The last two replaced PINs and the current one are refused.
    for (current, new) in [
        (&b"pin-three"[..], &b"pin-two"[..]),
        (b"pin-three", b"pin-one"),
        (b"pin-three", b"pin-three"),
    ] {
        assert_eq!(
            s.verifier.change_pin(1000, current, new, 2),
            Err(EnrolError::Reused),
            "{}",
            String::from_utf8_lossy(new)
        );
    }
    assert_eq!(
        s.verifier.verify(1000, b"pin-three"),
        Ok(true),
        "nothing changed"
    );
    // One more change pushes the oldest out of a history of two.
    s.verifier
        .change_pin(1000, b"pin-three", b"pin-four", 2)
        .unwrap();
    s.verifier
        .change_pin(1000, b"pin-four", b"pin-one", 2)
        .unwrap();
    assert_eq!(s.verifier.verify(1000, b"pin-one"), Ok(true));
}

#[test]
fn with_no_history_only_the_current_pin_is_refused() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    assert_eq!(
        s.verifier.change_pin(1000, b"pin-one", b"pin-one", 0),
        Err(EnrolError::Reused)
    );
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 0)
        .unwrap();
    s.verifier
        .change_pin(1000, b"pin-two", b"pin-one", 0)
        .unwrap();
    assert!(
        !record_text(&s).contains("[[history]]") && !record_text(&s).contains("keyed_history"),
        "nothing is remembered"
    );
}

#[test]
fn the_same_pin_in_another_form_is_the_same_pin() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    assert_eq!(
        s.verifier
            .change_pin(1000, b"1234", "１２３４".as_bytes(), 0),
        Err(EnrolError::Reused)
    );
}

#[test]
fn the_history_is_only_asked_after_the_current_pin_is_right() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 3)
        .unwrap();
    // A wrong current PIN gets the same answer whether or not the new PIN is a former one.
    assert_eq!(
        s.verifier.change_pin(1000, b"wrong", b"pin-one", 3),
        Err(EnrolError::WrongPin)
    );
    assert_eq!(
        s.verifier.change_pin(1000, b"wrong", b"brand-new", 3),
        Err(EnrolError::WrongPin)
    );
}

#[test]
fn the_history_never_holds_a_key_authorisation_or_a_pin() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    let first = record_text(&s);
    let key_salt = |t: &str| {
        t.lines()
            .find(|l| l.starts_with("salt"))
            .unwrap()
            .to_string()
    };
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 3)
        .unwrap();
    let text = record_text(&s);
    assert!(text.contains("[keyed_history]"));
    assert!(!text.contains("pin-one") && !text.contains("pin-two"));
    // The history salt is not the salt of the old key nor of the new one.
    let entry_salt = text
        .split("[keyed_history]")
        .nth(1)
        .unwrap()
        .lines()
        .find(|l| l.starts_with("salt"))
        .unwrap()
        .to_string();
    assert_ne!(entry_salt, key_salt(&first));
    assert_ne!(entry_salt, key_salt(&text));
}

#[test]
fn a_change_that_fails_leaves_the_history_alone() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 3)
        .unwrap();
    let before = record_text(&s);
    assert_eq!(
        s.verifier.change_pin(1000, b"wrong", b"pin-three", 3),
        Err(EnrolError::WrongPin)
    );
    assert_eq!(
        s.verifier.change_pin(1000, b"pin-two", b"pin-one", 3),
        Err(EnrolError::Reused)
    );
    assert_eq!(record_text(&s), before);
}

/// A temporary directory that only its owner can use, whatever the umask of the shell that runs the
/// tests (the code under test refuses a directory that others can write).
fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("a temporary directory")
}

/// The time of the test below: second 1000.
fn at_1000() -> u64 {
    1_000
}

#[test]
fn one_users_failed_pins_cannot_lock_out_another_user() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-of-a").unwrap();
    s.verifier.enrol(1001, b"pin-of-b").unwrap();
    // The Agent's limit as the Agent derives it: the policy asks for five, the TPM allows what it
    // allows (the software TPM's default is three) and the Agent keeps its own limit below it.
    let tpm_tries = TpmClient::new(&s.socket).limits().unwrap().max_tries;
    let (limits, _) = Limits {
        max_attempts: 5,
        lockout_secs: 600,
        max_lockout_secs: 86_400,
    }
    .capped_by_tpm(tpm_tries);
    let dir = private_tempdir();
    let lock = Arc::new(PinLockService::start(
        PinLockFile::new(dir.path().join("pinlock.toml"), me()),
        limits,
    ));
    let inbox = Arc::new(PinInbox::default());
    let verifier: Arc<dyn PinVerifier> = Arc::new(
        TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
            .with_params(Params::MINIMUM),
    );
    let prompt_of = |uid: u32, n: u8| PinTarget {
        opener: uid,
        prompt: eggkeep_dbus::PromptId::parse(&format!("{n:064x}")).unwrap(),
    };
    let (prompt_a, prompt_b) = (prompt_of(1000, 1), prompt_of(1001, 2));
    let mut method_a = PinMethod::for_prompt(
        1000,
        prompt_a.clone(),
        &inbox,
        Arc::clone(&lock),
        Arc::clone(&verifier),
        at_1000,
    )
    .unwrap();
    let mut method_b = PinMethod::for_prompt(
        1001,
        prompt_b.clone(),
        &inbox,
        Arc::clone(&lock),
        Arc::clone(&verifier),
        at_1000,
    )
    .unwrap();
    // User A keeps guessing, far more often than the TPM would stand.
    let mut reached_the_tpm = 0;
    let mut stopped_by_the_agent = false;
    for _ in 0..(tpm_tries + 5) {
        assert!(inbox.deliver_to(&prompt_a, zeroize::Zeroizing::new(b"wrong-guess".to_vec())));
        match method_a.run(&Cancel::default()) {
            MethodEnd::Failure(_) => reached_the_tpm += 1,
            MethodEnd::LockedOut(_) => {
                stopped_by_the_agent = true;
                break;
            }
            other => panic!("unexpected end: {other:?}"),
        }
    }
    assert!(stopped_by_the_agent, "the Agent's own counter must stop A");
    assert!(
        reached_the_tpm < tpm_tries,
        "A made {reached_the_tpm} wrong tries at a TPM that locks everybody at {tpm_tries}"
    );
    // B's right PIN still opens B's key: the TPM is not locked out.
    assert!(inbox.deliver_to(&prompt_b, zeroize::Zeroizing::new(b"pin-of-b".to_vec())));
    assert_eq!(method_b.run(&Cancel::default()), MethodEnd::Success);
}

#[test]
fn a_pin_key_that_the_tpm_does_not_hold_is_told_apart_from_a_key_that_it_does() {
    let (Some(first), Some(second)) = (stack(), stack()) else {
        return;
    };
    // No record: nothing is claimed.
    assert_eq!(first.verifier.key_loads(1000), None);
    first.verifier.enrol(1000, b"pin-one").unwrap();
    assert_eq!(first.verifier.key_loads(1000), Some(true));
    // The same record on a machine whose TPM is another one (a cleared TPM has a new seed).
    let theirs = second.records.join("1000");
    std::fs::create_dir_all(&theirs).unwrap();
    std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(
        first.records.join("1000").join("pin-root.toml"),
        theirs.join("pin-root.toml"),
    )
    .unwrap();
    assert_eq!(second.verifier.key_loads(1000), Some(false));
    // Nothing was counted as a wrong PIN: the TPM still answers normally.
    assert_eq!(second.verifier.verify(1000, b"pin-one"), Err(VerifyError));
    assert_eq!(first.verifier.verify(1000, b"pin-one"), Ok(true));
}

/// P-12: the PIN is checked by the TPM's authorisation and never compared in software. The right
/// PIN with the user's own record is refused by another TPM: nothing the Agent keeps is enough to
/// accept a PIN without the TPM that holds the key (#375).
#[test]
fn pin_is_never_compared_outside_the_tpm() {
    let (Some(own), Some(other)) = (stack(), stack()) else {
        return;
    };
    own.verifier.enrol(1000, b"right-pin").unwrap();
    let theirs = other.records.join("1000");
    std::fs::create_dir_all(&theirs).unwrap();
    std::fs::set_permissions(&theirs, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(
        own.records.join("1000").join("pin-root.toml"),
        theirs.join("pin-root.toml"),
    )
    .unwrap();
    assert!(other.verifier.available(1000), "the record is there");
    assert_ne!(
        other.verifier.verify(1000, b"right-pin"),
        Ok(true),
        "the right PIN and the right record, but not the TPM that holds the key"
    );
    // The control: on the TPM that holds the key the same PIN is right.
    assert_eq!(own.verifier.verify(1000, b"right-pin"), Ok(true));
}

#[test]
fn a_provider_that_is_not_there_claims_nothing_about_the_key() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    let dir = private_tempdir();
    let down = TpmVerifier::new(
        PinRecordStore::new(&s.records, me()),
        dir.path().join("none.sock"),
    );
    assert_eq!(down.key_loads(1000), None, "unknown is not cleared");
}

#[test]
fn an_expired_pin_still_signs_in() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    let store = PinRecordStore::new(&s.records, me());
    let mut record = store.load(1000).unwrap().unwrap();
    assert_eq!(
        s.verifier.pin_changed_at(1000),
        Some(record.changed_at),
        "the status reads the record's time"
    );
    // Set on 1970-01-01: expired under any policy, and still the key's authorisation.
    record.changed_at = 0;
    store.save(1000, &record).unwrap();
    assert_eq!(s.verifier.pin_changed_at(1000), Some(0));
    assert_eq!(s.verifier.verify(1000, b"1234"), Ok(true));
    assert_eq!(s.verifier.pin_changed_at(1001), None, "no record, no time");
}

/// A PIN of user 1000 that the record says was set at `changed_at`.
fn enrolled_at(s: &Stack, pin: &[u8], changed_at: u64) -> PinRecordStore {
    s.verifier.enrol(1000, pin).unwrap();
    let store = PinRecordStore::new(&s.records, me());
    let mut record = store.load(1000).unwrap().unwrap();
    record.changed_at = changed_at;
    store.save(1000, &record).unwrap();
    store
}

#[test]
fn a_change_starts_the_count_again() {
    let Some(s) = stack() else { return };
    let store = enrolled_at(&s, b"old-pin", 0);
    let before = eggkeep_agent::pinrecord::now_unix();
    s.verifier
        .change_pin(1000, b"old-pin", b"new-pin", 0)
        .unwrap();
    let changed_at = store.load(1000).unwrap().unwrap().changed_at;
    assert!(changed_at >= before, "{changed_at} < {before}");
}

#[test]
fn a_change_that_fails_keeps_the_old_time() {
    let Some(s) = stack() else { return };
    let store = enrolled_at(&s, b"old-pin", 12_345);
    assert_eq!(
        s.verifier.change_pin(1000, b"not-it", b"new-pin", 0),
        Err(EnrolError::WrongPin)
    );
    assert_eq!(store.load(1000).unwrap().unwrap().changed_at, 12_345);
}

/// Copies the PIN record of `from` over the place of `to`'s, as anyone who can write the Agent's
/// state directory could.
fn copy_record(s: &Stack, from: u32, to: u32) {
    let target = s.records.join(to.to_string());
    std::fs::create_dir_all(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = target.join("pin-root.toml");
    std::fs::copy(
        s.records.join(from.to_string()).join("pin-root.toml"),
        &path,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn a_pin_record_copied_over_another_users_does_not_open_with_the_copiers_pin() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    s.verifier.enrol(1001, b"9999").unwrap();
    copy_record(&s, 1000, 1001);
    // The original still opens for its own user. (Asked first: the wrong tries below count in the
    // software TPM's small limit, after which the provider no longer asks it.)
    assert_eq!(s.verifier.verify(1000, b"1234"), Ok(true));
    // The record is well formed and its key loads, so it is used; but the PIN is stretched with the
    // uid it is checked for, and 1000's PIN stretched for 1001 is not the key's authorisation
    // (R-19, #449).
    assert!(s.verifier.available(1001));
    assert_eq!(s.verifier.verify(1001, b"1234"), Ok(false));
    assert_eq!(
        s.verifier.change_pin(1001, b"1234", b"5678", 0),
        Err(EnrolError::WrongPin)
    );
}

#[test]
fn a_record_of_the_first_version_is_not_used() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    let path = s.records.join("1000").join("pin-root.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("version = 2"), "{text}");
    std::fs::write(&path, text.replace("version = 2", "version = 1")).unwrap();
    // Its PIN was stretched without the uid, so it could be another user's record: it is refused
    // and never replaced, as any record that cannot be trusted.
    assert!(!s.verifier.available(1000));
    assert_eq!(s.verifier.verify(1000, b"1234"), Err(VerifyError));
    assert_eq!(s.verifier.enrol(1000, b"1234"), Err(EnrolError::Record));
}

/// The record of user 1000 as the store reads it.
fn record_of(s: &Stack) -> eggkeep_agent::pinrecord::PinRecord {
    PinRecordStore::new(&s.records, me())
        .load(1000)
        .unwrap()
        .unwrap()
}

#[test]
fn a_copy_of_the_history_cannot_be_tested_without_the_tpm() {
    // ADR-0021, amendment of 2026-12-04: an entry is a keyed hash made by the TPM, so the slow
    // function alone, under any salt the record holds, never reproduces it.
    use eggkeep_agent::pinkdf::stretch;
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 3)
        .unwrap();
    s.verifier
        .change_pin(1000, b"pin-two", b"pin-three", 3)
        .unwrap();
    let record = record_of(&s);
    let keyed = record.keyed.clone().unwrap();
    assert_eq!(keyed.entries.len(), 2);
    for pin in [&b"pin-one"[..], b"pin-two"] {
        for salt in [keyed.salt, record.salt] {
            for params in [keyed.params, record.params] {
                let guess = stretch(pin, &salt, &params, 1000).unwrap();
                assert!(!keyed.entries.contains(guess.as_bytes()));
            }
        }
    }
}

#[test]
fn the_history_key_is_used_only_after_the_current_pin_is_proved() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 3)
        .unwrap();
    let before = record_text(&s);
    assert_eq!(
        s.verifier.change_pin(1000, b"wrong", b"pin-three", 3),
        Err(EnrolError::WrongPin)
    );
    assert_eq!(
        record_text(&s),
        before,
        "the record, its history and key are unchanged"
    );
}

#[test]
fn the_history_key_still_loads_after_the_pin_is_changed() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-a").unwrap();
    s.verifier.change_pin(1000, b"pin-a", b"pin-b", 5).unwrap();
    let key = record_of(&s).keyed.unwrap().key;
    s.verifier.change_pin(1000, b"pin-b", b"pin-c", 5).unwrap();
    assert_eq!(record_of(&s).keyed.unwrap().key, key, "the same key, kept");
    for former in [&b"pin-a"[..], b"pin-b"] {
        assert_eq!(
            s.verifier.change_pin(1000, b"pin-c", former, 5),
            Err(EnrolError::Reused)
        );
    }
}

#[test]
fn a_record_with_entries_of_the_old_form_is_checked_once_and_then_keyed() {
    use eggkeep_agent::pinkdf::stretch;
    use eggkeep_agent::pinrecord::HistoryEntry;
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-two").unwrap();
    // A record as the Agent wrote it before the history key: pin-one remembered the old way.
    let store = PinRecordStore::new(&s.records, me());
    let mut record = store.load(1000).unwrap().unwrap();
    // Collected from the device, not written over a fixed array, which a scanner reads as a
    // hard-coded salt.
    let mut bytes = Vec::with_capacity(16);
    std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::open("/dev/urandom").unwrap(), 16),
        &mut bytes,
    )
    .unwrap();
    let salt: [u8; 16] = bytes.try_into().unwrap();
    record.history = vec![HistoryEntry {
        params: record.params,
        salt,
        hash: *stretch(b"pin-one", &salt, &record.params, 1000)
            .unwrap()
            .as_bytes(),
    }];
    store.save(1000, &record).unwrap();
    assert_eq!(
        s.verifier.change_pin(1000, b"pin-two", b"pin-one", 3),
        Err(EnrolError::Reused),
        "the old entry is still checked"
    );
    s.verifier
        .change_pin(1000, b"pin-two", b"pin-three", 3)
        .unwrap();
    let after = record_of(&s);
    assert!(after.history.is_empty(), "the old form is dropped");
    assert_eq!(after.keyed.unwrap().entries.len(), 1);
    assert_eq!(
        s.verifier.change_pin(1000, b"pin-three", b"pin-two", 3),
        Err(EnrolError::Reused),
        "the PIN it replaced is keyed"
    );
}

#[test]
fn no_history_key_is_made_while_the_history_is_off() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 0)
        .unwrap();
    assert_eq!(record_of(&s).keyed, None);
    assert!(!record_text(&s).contains("keyed_history"));
}

#[test]
fn a_change_whose_history_cannot_be_asked_changes_nothing() {
    // Point 6 of the amendment: the current PIN is right, but the history key in the record is not
    // one the provider accepts (here the root key's own public part), so the TPM is not asked for
    // the history. The change fails as a fault, the history is never skipped, and the PIN stays.
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"pin-one").unwrap();
    s.verifier
        .change_pin(1000, b"pin-one", b"pin-two", 3)
        .unwrap();
    let store = PinRecordStore::new(&s.records, me());
    let mut record = store.load(1000).unwrap().unwrap();
    let mut keyed = record.keyed.clone().unwrap();
    keyed.key.public = record.blobs.public.clone();
    record.keyed = Some(keyed);
    store.save(1000, &record).unwrap();
    let before = record_text(&s);
    assert!(matches!(
        s.verifier.change_pin(1000, b"pin-two", b"pin-three", 3),
        Err(EnrolError::Tpm(_))
    ));
    assert_eq!(record_text(&s), before);
    assert_eq!(s.verifier.verify(1000, b"pin-two"), Ok(true));
}

// The unlock window (ADR-0029): a PIN set with the Agent's key makes an unlock index, and a right
// PIN at the login or lock screen opens it, so that a fingerprint or face match may open the root
// key. The window is closed with the Agent's key before each check, as the Agent does when the
// session locks, so that each check starts from a closed window.

/// The journal fields of one audit event.
type Fields = Vec<(&'static str, String)>;

/// Audit events, kept as their journal fields.
#[derive(Clone, Default)]
struct Notes(Arc<std::sync::Mutex<Vec<Fields>>>);

impl eggkeep_agent::audit::AuditSink for Notes {
    fn record(&self, event: &eggkeep_agent::audit::Event) {
        self.0.lock().unwrap().push(event.fields());
    }
}

impl Notes {
    /// The `EK_REASON` of every window event.
    fn reasons(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|fields| fields.contains(&("EK_EVENT", "window_closed_kept".to_string())))
            .filter_map(|fields| {
                fields
                    .iter()
                    .find(|(name, _)| *name == "EK_REASON")
                    .map(|(_, value)| value.clone())
            })
            .collect()
    }
}

/// An Agent key made through the stack's provider, kept in a file named `name`.
fn agent_key(s: &Stack, name: &str) -> Arc<eggkeep_agent::agentkey::AgentKey> {
    let store =
        eggkeep_agent::agentkey::AgentKeyStore::new(s.records.parent().unwrap().join(name), me());
    let (key, _) = store
        .load_or_make(|auth| TpmClient::new(&s.socket).make_agent_key(auth))
        .unwrap();
    Arc::new(key)
}

/// A verifier of the stack's records and provider with the Agent key `agent`, recording to `notes`.
fn with_agent(
    s: &Stack,
    agent: &Arc<eggkeep_agent::agentkey::AgentKey>,
    notes: &Notes,
) -> TpmVerifier {
    TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
        .with_params(Params::MINIMUM)
        .with_agent_key(Arc::clone(agent))
        .with_audit(Arc::new(eggkeep_agent::audit::Audit::new(Box::new(
            notes.clone(),
        ))))
}

/// The record of user 1000.
fn record_1000(s: &Stack) -> eggkeep_agent::pinrecord::PinRecord {
    PinRecordStore::new(&s.records, me())
        .load(1000)
        .unwrap()
        .unwrap()
}

/// Whether a match would open user 1000's root key now: the provider's match branch, signed by
/// `agent`.
fn match_opens(s: &Stack, agent: &eggkeep_agent::agentkey::AgentKey) -> bool {
    let record = record_1000(s);
    let unlock = record.unlock.expect("an unlock index").unlock;
    TpmClient::new(&s.socket)
        .open_by_match(record.blobs, unlock, agent.blobs.clone(), agent.password())
        .unwrap()
}

/// Closes user 1000's window with `agent`, as the Agent does when the session locks.
fn close(s: &Stack, agent: &eggkeep_agent::agentkey::AgentKey) {
    let record = record_1000(s);
    let unlock = record.unlock.expect("an unlock index").unlock;
    TpmClient::new(&s.socket)
        .close_window(record.blobs, unlock, agent.blobs.clone(), agent.password())
        .unwrap();
    assert!(!match_opens(s, agent), "the window is closed");
}

#[test]
fn a_pin_set_with_the_agent_key_makes_an_unlock_index() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    let record = record_1000(&s);
    let unlock = record.unlock.expect("an unlock index");
    assert_eq!(unlock.agent_public, agent.blobs.public);
    assert!(unlock.unlock.match_branch.is_some());
    // The status still sees the key, and the PIN still checks.
    assert_eq!(verifier.key_loads(1000), Some(true));
    assert_eq!(verifier.verify(1000, b"1234"), Ok(true));
    assert_eq!(verifier.verify(1000, b"1235"), Ok(false));
}

/// A verifier whose Agent has no key yet and makes it through the provider at `socket`.
fn without_a_key_yet(s: &Stack, socket: &std::path::Path, notes: &Notes) -> TpmVerifier {
    use eggkeep_agent::agentkey::{AgentKeySlot, AgentKeyStore};
    let file = s.records.parent().unwrap().join("agent-key.toml");
    let slot = AgentKeySlot::new(AgentKeyStore::new(file, me()), socket)
        .with_patience(Duration::from_millis(100));
    TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
        .with_params(Params::MINIMUM)
        .with_agent_key_slot(Arc::new(slot))
        .with_audit(Arc::new(eggkeep_agent::audit::Audit::new(Box::new(
            notes.clone(),
        ))))
}

#[test]
fn a_pin_set_before_the_agent_has_its_key_waits_for_the_key() {
    let Some(s) = stack() else { return };
    let notes = Notes::default();
    let verifier = without_a_key_yet(&s, &s.socket, &notes);
    verifier.enrol(1000, b"1234").unwrap();
    assert!(notes.reasons().is_empty(), "no PIN-only enrolment");
    let agent = agent_key(&s, "agent-key.toml");
    assert_eq!(
        record_1000(&s)
            .unlock
            .expect("an unlock index")
            .agent_public,
        agent.blobs.public
    );
    close(&s, &agent);
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert!(match_opens(&s, &agent), "the same verifier uses it");
}

#[test]
fn a_pin_is_not_set_before_the_provider_answers() {
    // #753: on a slow TPM such a PIN had no window, and only starting over repaired it. The PIN's own
    // provider answers here, so that only the missing key can refuse it.
    let Some(s) = stack() else { return };
    let notes = Notes::default();
    let none = s.records.parent().unwrap().join("none.sock");
    let verifier = without_a_key_yet(&s, &none, &notes);
    assert!(matches!(
        verifier.enrol(1000, b"1234"),
        Err(EnrolError::Tpm(_))
    ));
    assert!(!verifier.available(1000), "no record was written");
    assert!(notes.reasons().is_empty());
}

#[test]
fn a_right_pin_at_the_lock_screen_opens_the_window() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert!(match_opens(&s, &agent));
}

#[test]
fn after_a_start_no_match_opens_the_window_before_the_pin() {
    use eggkeep_agent::unlock::open::Opener;
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    assert!(verifier.pin_typed_since_start(1000));
    let s = restarted(s);
    assert!(!verifier.pin_typed_since_start(1000));
    assert!(!verifier.open_after_match(1000));
    // The PIN for `sudo` is no unlock, and a wrong one is none either.
    assert_eq!(verifier.verify_and_open(1000, b"1234", false), Ok(true));
    assert_eq!(verifier.verify_and_open(1000, b"9999", true), Ok(false));
    assert!(!verifier.pin_typed_since_start(1000));
    // The PIN at the login screen is.
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert!(verifier.pin_typed_since_start(1000));
    assert!(match_opens(&s, &agent));
}

#[test]
fn a_match_at_the_lock_screen_opens_the_window_after_the_pin() {
    use eggkeep_agent::unlock::open::Opener;
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    assert!(verifier.pin_typed_since_start(1000), "a lock is no restart");
    assert!(verifier.open_after_match(1000));
    assert!(match_opens(&s, &agent));
    close(&s, &agent);
}

#[test]
fn a_right_passkey_pin_opens_the_window_also_after_a_start() {
    use eggkeep_agent::unlock::open::Opener;
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    let s = restarted(s);
    let pin = |pin| verifier.stretched(1000, pin).unwrap();
    assert!(!verifier.open_with_pin(1000, pin(b"9999")));
    assert!(!match_opens(&s, &agent));
    assert!(verifier.open_with_pin(1000, pin(b"1234")));
    assert!(match_opens(&s, &agent));
    // A window that is open already stays so.
    assert!(verifier.open_with_pin(1000, pin(b"1234")));
}

#[test]
fn without_an_answer_from_the_tpm_only_the_pin_is_accepted() {
    use eggkeep_agent::unlock::open::Opener;
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    assert!(!verifier.pin_typed_since_start(1000), "no PIN is set");
    verifier.enrol(1000, b"1234").unwrap();
    assert!(verifier.pin_typed_since_start(1000));
    // An index of another key of the Agent, and a provider that is not there.
    let other = agent_key(&s, "other-key.toml");
    assert!(!with_agent(&s, &other, &Notes::default()).pin_typed_since_start(1000));
    let nobody = TpmVerifier::new(
        PinRecordStore::new(&s.records, me()),
        s.records.join("no.sock"),
    )
    .with_agent_key(Arc::clone(&agent));
    assert!(!nobody.pin_typed_since_start(1000));
    assert!(!nobody.open_after_match(1000));
}

#[test]
fn a_right_pin_for_sudo_does_not_open_the_window() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    assert_eq!(verifier.verify_and_open(1000, b"1234", false), Ok(true));
    assert!(!match_opens(&s, &agent));
    // `verify` alone, as every caller that is not the PIN method uses it, opens nothing either.
    assert_eq!(verifier.verify(1000, b"1234"), Ok(true));
    assert!(!match_opens(&s, &agent));
}

#[test]
fn checking_a_passkey_pin_alone_does_not_open_the_unlock_window() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    // The value of the right PIN opens the root key and that of a wrong one does not, which only the
    // TPM says; neither opens the window.
    let record = record_1000(&s);
    let unlock = record.unlock.expect("an unlock index").unlock;
    let client = TpmClient::new(&s.socket);
    for (pin, right) in [(b"1234", true), (b"9999", false)] {
        let auth = verifier.stretched(1000, pin).expect("a value for any PIN");
        let opened = client.verify_bound(record.blobs.clone(), unlock.clone(), auth);
        assert_eq!(opened.unwrap(), right);
        assert!(!match_opens(&s, &agent));
    }
    // A user without a PIN has none.
    assert!(verifier.stretched(1001, b"1234").is_err());
}

#[test]
fn the_agent_asks_the_tpm_whether_a_match_would_open_the_root_key() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    let keys = || TpmKeys::new(PinRecordStore::new(&s.records, me()), &s.socket);
    let with_key = keys().with_agent_key(Arc::clone(&agent));
    assert!(!with_key.match_opens(1000), "a user without a PIN");
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    assert!(!with_key.match_opens(1000), "the window is closed");
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert!(with_key.match_opens(1000));
    assert!(!keys().match_opens(1000), "no Agent key");
    // An index that was made with another key of the Agent opens nothing.
    let other = agent_key(&s, "other-key.toml");
    assert!(!keys().with_agent_key(other).match_opens(1000));
    close(&s, &agent);
    assert!(!with_key.match_opens(1000), "closed again");
}

#[test]
fn a_wrong_pin_does_not_open_the_window() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let notes = Notes::default();
    let verifier = with_agent(&s, &agent, &notes);
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    assert_eq!(verifier.verify_and_open(1000, b"9999", true), Ok(false));
    assert!(!match_opens(&s, &agent));
    assert!(notes.reasons().is_empty(), "a wrong PIN is no failed write");
}

#[test]
fn a_pin_change_moves_the_window_to_the_new_pin() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"old-pin").unwrap();
    // With a history, so that the history key is made under the root key with the match branch.
    verifier
        .change_pin(1000, b"old-pin", b"new-pin", 3)
        .unwrap();
    assert!(record_1000(&s).keyed.is_some());
    close(&s, &agent);
    assert_eq!(verifier.verify_and_open(1000, b"old-pin", true), Ok(false));
    assert!(!match_opens(&s, &agent));
    assert_eq!(verifier.verify_and_open(1000, b"new-pin", true), Ok(true));
    assert!(match_opens(&s, &agent));
    // The history refuses the old PIN, as without an unlock index.
    assert_eq!(
        verifier.change_pin(1000, b"new-pin", b"old-pin", 3),
        Err(EnrolError::Reused)
    );
    assert_eq!(verifier.key_loads(1000), Some(true));
}

#[test]
fn a_record_without_an_unlock_index_stays_pin_only() {
    let Some(s) = stack() else { return };
    let notes = Notes::default();
    let plain = TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
        .with_params(Params::MINIMUM)
        .with_audit(Arc::new(eggkeep_agent::audit::Audit::new(Box::new(
            notes.clone(),
        ))));
    plain.enrol(1000, b"1234").unwrap();
    assert_eq!(notes.reasons(), vec!["pin-only-enrolment".to_string()]);
    assert!(record_1000(&s).unlock.is_none());
    // A verifier that has A now still treats the record as PIN-only, and changes it as before.
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert_eq!(verifier.verify(1000, b"1235"), Ok(false));
    verifier.change_pin(1000, b"1234", b"5678", 1).unwrap();
    assert!(record_1000(&s).unlock.is_none());
    assert_eq!(verifier.verify(1000, b"5678"), Ok(true));
    assert_eq!(verifier.key_loads(1000), Some(true));
}

#[test]
fn an_index_made_with_an_earlier_agent_key_is_never_opened() {
    let Some(s) = stack() else { return };
    let earlier = agent_key(&s, "earlier-key.toml");
    with_agent(&s, &earlier, &Notes::default())
        .enrol(1000, b"1234")
        .unwrap();
    close(&s, &earlier);
    let notes = Notes::default();
    let later = agent_key(&s, "later-key.toml");
    let verifier = with_agent(&s, &later, &notes);
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert!(!match_opens(&s, &earlier), "the window stayed closed");
    assert_eq!(notes.reasons(), vec!["earlier-agent-key".to_string()]);
}

#[test]
fn a_failed_window_write_still_accepts_the_pin() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    close(&s, &agent);
    // The record's index is replaced by one whose PIN branch does not match U's policy: the check of
    // the PIN against the root key still passes, the write of 1 is refused.
    let store = PinRecordStore::new(&s.records, me());
    let mut record = record_1000(&s);
    let good = record.clone();
    record.unlock.as_mut().unwrap().unlock.pin_branch[0] ^= 1;
    store.save(1000, &record).unwrap();
    let notes = Notes::default();
    let verifier = with_agent(&s, &agent, &notes);
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert_eq!(notes.reasons(), vec!["write-failed".to_string()]);
    store.save(1000, &good).unwrap();
    assert!(!match_opens(&s, &agent), "the window stayed closed");
}

// Closing (#502): the verifier is the unlock state manager's closer over the same records.

/// Whether a match would open the root key of `uid` now.
fn match_opens_for(s: &Stack, uid: u32, agent: &eggkeep_agent::agentkey::AgentKey) -> bool {
    let record = PinRecordStore::new(&s.records, me())
        .load(uid)
        .unwrap()
        .unwrap();
    let unlock = record.unlock.expect("an unlock index").unlock;
    TpmClient::new(&s.socket)
        .open_by_match(record.blobs, unlock, agent.blobs.clone(), agent.password())
        .unwrap()
}

/// logind as the unlock state manager asks it: nobody is logged in.
struct NobodyLoggedIn;

impl eggkeep_agent::unlock::Sessions for NobodyLoggedIn {
    fn users_with_sessions(&self) -> Option<Vec<u32>> {
        Some(Vec::new())
    }
}

#[test]
fn the_unlock_state_manager_closes_real_windows_on_lock_and_at_start() {
    use eggkeep_agent::unlock::{Closer, UnlockEvent, UnlockState};
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = Arc::new(with_agent(&s, &agent, &Notes::default()));
    // Two users with an index, whose windows are open after enrolment, and one PIN-only user.
    verifier.enrol(1000, b"1234").unwrap();
    verifier.enrol(1001, b"5678").unwrap();
    TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
        .with_params(Params::MINIMUM)
        .enrol(1002, b"0000")
        .unwrap();
    assert_eq!(verifier.holders(), vec![1000, 1001]);
    assert!(match_opens_for(&s, 1000, &agent) && match_opens_for(&s, 1001, &agent));
    let state = UnlockState::new(verifier.clone(), Arc::new(NobodyLoggedIn));
    // A lock of 1000's session closes 1000's window only.
    let closed = state.handle(UnlockEvent::Locked { uid: Some(1000) });
    assert!(closed.iter().all(|close| close.done && close.uid == 1000));
    assert!(!match_opens_for(&s, 1000, &agent));
    assert!(match_opens_for(&s, 1001, &agent));
    // At start every window is closed; an index closed already is no failure.
    let closed = state.handle(UnlockEvent::Started);
    assert_eq!(closed.len(), 2);
    assert!(closed.iter().all(|close| close.done), "{closed:?}");
    assert!(!match_opens_for(&s, 1001, &agent));
    // The PIN at the lock screen opens it again.
    assert_eq!(verifier.verify_and_open(1001, b"5678", true), Ok(true));
    assert!(match_opens_for(&s, 1001, &agent));
}

#[test]
fn an_agent_without_its_key_or_with_another_holds_no_window() {
    use eggkeep_agent::unlock::Closer;
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    with_agent(&s, &agent, &Notes::default())
        .enrol(1000, b"1234")
        .unwrap();
    assert!(s.verifier.holders().is_empty(), "no Agent key");
    assert!(s.verifier.close(1000).is_err());
    let later = agent_key(&s, "later-key.toml");
    let other = with_agent(&s, &later, &Notes::default());
    assert!(other.holders().is_empty(), "an earlier Agent key's index");
    assert!(other.close(1000).is_err());
}

/// The password of the passkey file in the tests below.
const FILE_PASSWORD: &str = "correct horse battery";

fn file_password(text: &str) -> Password {
    Password::new(Zeroizing::new(text.as_bytes().to_vec())).unwrap()
}

impl Stack {
    fn store(&self) -> PinRecordStore {
        PinRecordStore::new(&self.records, me())
    }

    /// Whether the kept copy gives back `expected` with `pin`; `None` when the TPM calls the PIN wrong.
    fn gives_back(&self, pin: &[u8], expected: &str) -> Option<bool> {
        let record = self.store().load(1000).unwrap().unwrap();
        let sealed = self.store().load_sealed(1000).unwrap().unwrap();
        let auth = self.verifier.stretched(1000, pin).unwrap();
        let unlock = record.unlock.map(|kept| kept.unlock);
        TpmClient::new(&self.socket)
            .unseal_password(record.blobs, unlock, auth, sealed)
            .unwrap()
            .map(|password| password.as_bytes() == expected.as_bytes())
    }
}

/// P-87: see `docs/security/properties.md`.
#[test]
fn the_sealed_password_opens_with_the_pin_and_survives_a_pin_change() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    assert_eq!(s.store().load_sealed(1000), Ok(None), "nothing set up yet");
    s.verifier
        .seal_file_password(1000, b"1234", file_password(FILE_PASSWORD))
        .unwrap();
    assert_eq!(s.gives_back(b"1234", FILE_PASSWORD), Some(true));
    assert_eq!(s.gives_back(b"4321", FILE_PASSWORD), None, "a wrong PIN");

    s.verifier.change_pin(1000, b"1234", b"5678", 0).unwrap();
    assert_eq!(s.gives_back(b"5678", FILE_PASSWORD), Some(true));
    assert_eq!(s.gives_back(b"1234", FILE_PASSWORD), None, "the old PIN");
}

#[test]
fn a_wrong_pin_seals_nothing_and_keeps_the_earlier_copy() {
    let Some(s) = stack() else { return };
    let seal = |pin: &[u8], text| {
        s.verifier
            .seal_file_password(1000, pin, file_password(text))
    };
    assert_eq!(seal(b"1234", "a"), Err(EnrolError::NotEnrolled));
    s.verifier.enrol(1000, b"1234").unwrap();
    seal(b"1234", FILE_PASSWORD).unwrap();
    let kept = s.store().load_sealed(1000).unwrap();
    assert_eq!(seal(b"9999", "another"), Err(EnrolError::WrongPin));
    assert_eq!(s.store().load_sealed(1000).unwrap(), kept);
    // One wrong PIN alone: near the TPM's own limit the provider asks it nothing more
    // (ADR-0021, amendment of 2026-11-23).
    seal(b"1234", "another").unwrap();
    assert_eq!(s.gives_back(b"1234", "another"), Some(true));
}

#[test]
fn a_reset_deletes_the_sealed_password() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    s.verifier
        .seal_file_password(1000, b"1234", file_password(FILE_PASSWORD))
        .unwrap();
    s.verifier.forget(1000).unwrap();
    assert!(!s.store().sealed_path(1000).exists());
    assert!(!s.store().path(1000).exists());
    s.verifier.forget(1000).unwrap();
}

/// Whether the TPM still holds the unlock index of `record`.
fn index_is_there(s: &Stack, record: &eggkeep_agent::pinrecord::PinRecord) -> bool {
    let unlock = record.unlock.as_ref().unwrap().unlock.clone();
    TpmClient::new(&s.socket)
        .pin_typed_since_start(unlock)
        .is_ok()
}

/// P-44: see `docs/security/properties.md`.
#[test]
fn reset_removes_the_unlock_record_from_the_tpm() {
    let Some(s) = stack() else { return };
    let verifier = with_agent(&s, &agent_key(&s, "agent-key.toml"), &Notes::default());
    verifier.enrol(1000, b"1234").unwrap();
    let before = record_1000(&s);
    assert!(index_is_there(&s, &before));
    verifier.forget(1000).unwrap();
    assert!(!index_is_there(&s, &before));
    assert!(!s.store().path(1000).exists());
}

/// P-44: otherwise a user who repeats the two fills the TPM, and nobody on the computer can set a PIN.
#[test]
fn repeated_reset_and_enrolment_leaves_one_index_per_user() {
    let Some(s) = stack() else { return };
    let verifier = with_agent(&s, &agent_key(&s, "agent-key.toml"), &Notes::default());
    let index = || record_1000(&s).unlock.unwrap().unlock.index;
    verifier.enrol(1000, b"1234").unwrap();
    let first = index();
    for _ in 0..3 {
        verifier.forget(1000).unwrap();
        verifier.enrol(1000, b"1234").unwrap();
        assert_eq!(index(), first, "the lowest free number is free again");
    }
}

/// P-44: a reset is the way out of a forgotten PIN, so a TPM that does not answer does not stop it. The
/// index then stays.
#[test]
fn a_reset_succeeds_when_the_tpm_does_not_answer() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    with_agent(&s, &agent, &Notes::default())
        .enrol(1000, b"1234")
        .unwrap();
    let before = record_1000(&s);
    let nowhere = s.records.with_file_name("nobody.sock");
    let cut_off = TpmVerifier::new(s.store(), nowhere).with_agent_key(agent);
    cut_off.forget(1000).unwrap();
    assert!(!s.store().path(1000).exists());
    assert!(index_is_there(&s, &before));
}

/// P-44: the record is the only place that names the index.
#[test]
fn an_enrolment_whose_record_cannot_be_saved_leaves_no_index() {
    let Some(s) = stack() else { return };
    let agent = agent_key(&s, "agent-key.toml");
    let verifier = with_agent(&s, &agent, &Notes::default());
    verifier.enrol(1001, b"1234").unwrap();
    let other = s.store().load(1001).unwrap().unwrap();
    // The folder of the user cannot be made where a file has its name.
    std::fs::write(s.records.join("1000"), b"in the way").unwrap();
    assert_eq!(verifier.enrol(1000, b"1234"), Err(EnrolError::Record));
    std::fs::remove_file(s.records.join("1000")).unwrap();
    verifier.enrol(1000, b"1234").unwrap();
    assert_eq!(
        record_1000(&s).unlock.unwrap().unlock.index,
        other.unlock.unwrap().unlock.index + 1,
        "the number of the failed enrolment is free again"
    );
}

#[test]
fn the_file_of_the_sealed_password_does_not_hold_the_password() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    s.verifier
        .seal_file_password(1000, b"1234", file_password(FILE_PASSWORD))
        .unwrap();
    let path = s.store().sealed_path(1000);
    let text = std::fs::read_to_string(&path).unwrap();
    let in_hex: String = FILE_PASSWORD.bytes().map(|b| format!("{b:02x}")).collect();
    assert!(!text.contains(FILE_PASSWORD) && !text.contains(&in_hex));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_sealed_password_others_can_read_is_not_trusted() {
    let directory = private_tempdir();
    let store = PinRecordStore::new(directory.path(), me());
    let blobs = eggkeep_tpm_provider::wire::Blobs {
        public: vec![1; 8],
        private: vec![2; 8],
    };
    store.save_sealed(1000, &blobs).unwrap();
    assert_eq!(store.load_sealed(1000), Ok(Some(blobs)));
    let path = store.sealed_path(1000);
    let good = std::fs::read_to_string(&path).unwrap();
    for bad in [
        String::new(),
        good.replace("version = 1", "version = 2"),
        good.replace("0101", "zz01"),
        format!("{good}more = 1\n"),
        good.lines().take(2).collect::<Vec<_>>().join("\n"),
    ] {
        std::fs::write(&path, bad).unwrap();
        assert_eq!(store.load_sealed(1000), Err(RecordError::Untrusted));
    }
    std::fs::write(&path, &good).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(store.load_sealed(1000), Err(RecordError::Untrusted));
}

#[test]
fn a_wrong_pin_before_any_set_up_leaves_no_sealed_password() {
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    let sealed = s
        .verifier
        .seal_file_password(1000, b"9999", file_password(FILE_PASSWORD));
    assert_eq!(sealed, Err(EnrolError::WrongPin));
    assert!(!s.store().sealed_path(1000).exists());
}

/// A stand-in for the bridge and a file that [`FILE_PASSWORD`] opens. It answers once `gate` lets it.
struct OneFile {
    /// What is in the file.
    holds: Mutex<Vec<Named>>,
    /// Held by a test that wants the bridge to be slow.
    gate: Mutex<()>,
    /// How often it opened the file.
    opened: AtomicUsize,
}

impl PasskeyFiles for OneFile {
    fn set_up(&self, _uid: u32, _password: Zeroizing<String>) -> bool {
        true
    }

    fn list(&self, uid: u32, password: Zeroizing<String>) -> Option<Vec<Named>> {
        assert_eq!(uid, 1000);
        self.opened.fetch_add(1, Ordering::SeqCst);
        let _open = self.gate.lock().unwrap();
        (password.as_str() == FILE_PASSWORD).then(|| self.holds.lock().unwrap().clone())
    }
}

fn named(website: u8, id: u8) -> Named {
    Named {
        relying_party_hash: [website; 32],
        credential_id: vec![id; 32],
        user_name: format!("ada{id}"),
        created_at: 1_700_000_000,
    }
}

/// The stack with a list of portable passkeys, a file with one passkey in it, and a PIN set.
fn with_list(
    s: &Stack,
) -> (
    TpmVerifier,
    Arc<PortablePasskeys>,
    Arc<OneFile>,
    Arc<Renewal>,
) {
    let file = Arc::new(OneFile {
        holds: Mutex::new(vec![named(1, 1)]),
        gate: Mutex::new(()),
        opened: AtomicUsize::new(0),
    });
    let list = Arc::new(PortablePasskeys::new(&s.records, me()));
    let files = Arc::clone(&file) as Arc<dyn PasskeyFiles>;
    let renewal = Arc::new(Renewal::new(Arc::clone(&list), s.store(), &s.socket, files));
    let verifier = TpmVerifier::new(s.store(), &s.socket)
        .with_params(Params::MINIMUM)
        .with_portable_passkeys(Arc::clone(&renewal));
    verifier.enrol(1000, b"1234").unwrap();
    (verifier, list, file, renewal)
}

/// Waits for `done`, for at most ten seconds.
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < until, "{what} did not happen in time");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// P-88: see `docs/security/properties.md`.
#[test]
fn the_list_of_portable_passkeys_is_renewed_at_the_set_up_and_at_a_pin_entry() {
    let Some(s) = stack() else { return };
    let (verifier, list, file, _) = with_list(&s);
    // Before the file is set up there is no password, so nothing is asked.
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert_eq!(list.load(1000), Ok(vec![]));
    verifier
        .seal_file_password(1000, b"1234", file_password(FILE_PASSWORD))
        .unwrap();
    wait_until("the first list", || {
        list.load(1000) == Ok(vec![named(1, 1)])
    });
    assert_eq!(file.opened.load(Ordering::SeqCst), 1);

    // The whole list is replaced: what is gone from the file is gone from the list.
    *file.holds.lock().unwrap() = vec![named(2, 2), named(2, 3)];
    assert_eq!(verifier.verify_and_open(1000, b"9999", true), Ok(false));
    assert_eq!(verifier.verify_and_open(1000, b"1234", false), Ok(true));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        file.opened.load(Ordering::SeqCst),
        1,
        "a wrong PIN and a PIN that opens no window open no file"
    );
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    wait_until("the renewal", || {
        list.load(1000) == Ok(vec![named(2, 2), named(2, 3)])
    });
}

#[test]
fn a_slow_bridge_keeps_nobody_from_signing_in() {
    let Some(s) = stack() else { return };
    let (verifier, list, file, _) = with_list(&s);
    let closed = file.gate.lock().unwrap();
    verifier
        .seal_file_password(1000, b"1234", file_password(FILE_PASSWORD))
        .unwrap();
    // The bridge has not answered yet, and the PIN has.
    assert_eq!(verifier.verify_and_open(1000, b"1234", true), Ok(true));
    assert_eq!(list.load(1000), Ok(vec![]));
    drop(closed);
    wait_until("the list", || list.load(1000) == Ok(vec![named(1, 1)]));
}

/// P-88: see `docs/security/properties.md`.
#[test]
fn a_reset_deletes_the_list_and_a_renewal_under_way_does_not_bring_it_back() {
    let Some(s) = stack() else { return };
    let (verifier, list, file, renewal) = with_list(&s);
    verifier
        .seal_file_password(1000, b"1234", file_password(FILE_PASSWORD))
        .unwrap();
    wait_until("the list", || list.path(1000).exists());
    let record = s.store().load(1000).unwrap().unwrap();
    let auth = verifier.stretched(1000, b"1234").unwrap();

    let closed = file.gate.lock().unwrap();
    let before = file.opened.load(Ordering::SeqCst);
    let late = std::thread::spawn(move || renewal.run(1000, record.blobs, None, auth));
    wait_until("the late renewal", || {
        file.opened.load(Ordering::SeqCst) > before
    });
    verifier.forget(1000).unwrap();
    assert!(!list.path(1000).exists());
    drop(closed);
    late.join().unwrap();
    assert!(!list.path(1000).exists());
}

/// P-88: see `docs/security/properties.md`.
#[test]
fn a_damaged_list_offers_no_portable_passkey() {
    let directory = private_tempdir();
    let list = PortablePasskeys::new(directory.path(), me());
    let two = [named(1, 1), named(2, 2)];
    list.replace(1000, &two, || true).unwrap();
    assert_eq!(list.load(1000), Ok(two.to_vec()));
    assert_eq!(list.load(1001), Ok(vec![]));
    let path = list.path(1000);
    let good = std::fs::read_to_string(&path).unwrap();
    let hash = "01".repeat(32);
    for bad in [
        String::new(),
        good.replace("version = 2", "version = 1"),
        good.replacen(&hash, &hash[2..], 1),
        good.replacen(&hash, "", 2),
        format!("more = 1\n{good}"),
        good.replacen("created_at", "made", 1),
        good.replacen("name = \"ada1\"\n", "", 1),
        good[..good.len() - 14].to_string(),
    ] {
        std::fs::write(&path, bad).unwrap();
        assert_eq!(list.load(1000), Err(RecordError::Untrusted));
    }
    std::fs::write(&path, &good).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(list.load(1000), Err(RecordError::Untrusted));
}

/// P-88: see `docs/security/properties.md`.
#[test]
fn the_list_holds_no_key_and_no_website_name() {
    let directory = private_tempdir();
    let list = PortablePasskeys::new(directory.path(), me());
    list.replace(1000, &[named(1, 1)], || true).unwrap();
    let mode = std::fs::metadata(list.path(1000)).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    // A version and, for each passkey, the hash of the website, the ID, the account name and the date.
    let text = std::fs::read_to_string(list.path(1000)).unwrap();
    let digits = "01".repeat(32);
    assert_eq!(
        text,
        format!(
            "version = 2\n\n[[passkey]]\nwebsite = \"{digits}\"\nid = \"{digits}\"\n\
             name = \"ada1\"\ncreated_at = 1700000000\n"
        )
    );
}

/// The largest list that the bridge can send is one the Agent can read again.
#[test]
fn the_largest_list_of_the_bridge_fits() {
    let directory = private_tempdir();
    let list = PortablePasskeys::new(directory.path(), me());
    // Many passkeys with short parts take the most words around them, and a name of control characters
    // the most escapes.
    let one = |name: String| Named {
        relying_party_hash: [1; 32],
        credential_id: vec![1],
        user_name: name,
        created_at: u64::MAX,
    };
    let short = vec![one(String::new()); MAX_ANSWER / 45];
    let long = vec![one("\u{1}".repeat(MAX_ANSWER - 49))];
    for most in [short, long] {
        assert!(encode_answer(&Answer::AllListed(most.clone())).is_some());
        list.replace(1000, &most, || true).unwrap();
        assert_eq!(list.load(1000).unwrap().len(), most.len());
    }
}

#[test]
fn a_paused_pin_is_never_sent_to_the_tpm() {
    // P-36, #837: at half of the TPM's tries the Agent asks it about no PIN any more, neither a wrong
    // one nor the right one, and says for how long at most. The TPM's count shows that it was not asked.
    let Some(s) = stack() else { return };
    s.verifier.enrol(1000, b"1234").unwrap();
    assert_eq!(s.verifier.held_back_for(1000), None);
    let client = TpmClient::new(&s.socket);
    let limits = client.limits().unwrap();
    let half = limits.max_tries.div_ceil(2);
    for _ in 0..half {
        assert_eq!(s.verifier.verify(1000, b"wrong"), Ok(false));
    }
    assert_eq!(client.limits().unwrap().counted, half);
    for pin in [&b"wrong"[..], b"1234"] {
        assert_eq!(s.verifier.verify(1000, pin), Err(VerifyError));
        assert!(matches!(
            s.verifier.change_pin(1000, pin, b"5678", 0),
            Err(EnrolError::Tpm(_))
        ));
    }
    assert_eq!(client.limits().unwrap().counted, half);
    let wait = Some(limits.interval_secs.max(1));
    assert_eq!(s.verifier.held_back_for(1000), wait);
    assert_eq!(s.verifier.held_back_until_retry(1000), wait);
}

/// Has the software TPM allow 16 wrong tries and forget one in 1000 s: with its own few, half of them would be
/// the provider's last try already. `None` without tpm2-tools, which `EK_REQUIRE_SWTPM=1` makes a failure.
fn allow_sixteen_tries(s: &Stack) -> Option<()> {
    let set = std::process::Command::new("tpm2_dictionarylockout")
        .args(["-T", &s._soft.tcti(), "--setup-parameters"])
        .args(["--max-tries=16", "--recovery-time=1000"])
        .arg("--lockout-recovery-time=1000")
        .status()
        .is_ok_and(|status| status.success());
    if !set {
        assert!(
            std::env::var_os("EK_REQUIRE_SWTPM").is_none(),
            "tpm2_dictionarylockout is required and did not run"
        );
        eprintln!("SKIPPED: tpm2_dictionarylockout is not installed or refused");
        return None;
    }
    assert_eq!(TpmClient::new(&s.socket).limits().unwrap().max_tries, 16);
    Some(())
}

/// The stack with users 1000 and 1001, both with the PIN 1234, a PIN lock, and the TPM's count at half.
fn paused() -> Option<(Stack, Arc<PinLockService>, TpmVerifier)> {
    let s = stack()?;
    allow_sixteen_tries(&s)?;
    let limits = Limits {
        max_attempts: 5,
        lockout_secs: 60,
        max_lockout_secs: 3600,
    };
    let file = PinLockFile::new(s.records.with_file_name("pause.toml"), me());
    let lock = Arc::new(PinLockService::start(file, limits));
    let verifier = TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
        .with_params(Params::MINIMUM)
        .with_pin_lock(Arc::clone(&lock));
    for uid in [1000, 1001] {
        verifier.enrol(uid, b"1234").unwrap();
    }
    for _ in 0..TpmClient::new(&s.socket)
        .limits()
        .unwrap()
        .max_tries
        .div_ceil(2)
    {
        assert_eq!(verifier.verify(1000, b"wrong"), Ok(false));
    }
    assert_eq!(verifier.verify(1000, b"1234"), Err(VerifyError));
    Some((s, lock, verifier))
}

/// The TPM's count of wrong tries now.
fn counted(s: &Stack) -> u32 {
    TpmClient::new(&s.socket).limits().unwrap().counted
}

/// P-36, #843: see `docs/security/properties.md`.
#[test]
fn three_wrong_pins_after_the_early_end_pause_the_pin_again() {
    let Some((s, lock, verifier)) = paused() else {
        return;
    };
    let before = counted(&s);
    let wait = verifier.held_back_for(1000);
    assert!(wait.is_some());
    assert_eq!(
        lock.end_early(1000, 0, Pause::On, true),
        Ok(EarlyEnd::Possible)
    );
    assert_eq!(verifier.held_back_for(1000), None);
    // The right PIN costs nothing, as often as it is typed.
    for _ in 0..5 {
        assert_eq!(verifier.verify(1000, b"1234"), Ok(true));
        lock.record_pin_success(1000).unwrap();
    }
    verifier.change_pin(1000, b"1234", b"5678", 0).unwrap();
    // A wrong one spends a try, in a sign-in and in a change of the PIN, whatever comes between.
    assert_eq!(verifier.verify(1000, b"wrong"), Ok(false));
    assert_eq!(
        verifier.change_pin(1000, b"wrong", b"9999", 0),
        Err(EnrolError::WrongPin)
    );
    assert_eq!(verifier.verify(1000, b"5678"), Ok(true));
    assert_eq!(verifier.verify(1000, b"wrong"), Ok(false));
    for pin in [&b"wrong"[..], b"5678"] {
        assert_eq!(verifier.verify(1000, pin), Err(VerifyError));
    }
    assert_eq!(counted(&s), before + 3);
    assert!(verifier.held_back_for(1000).is_some());
    assert_eq!(
        lock.end_early(1000, 0, Pause::On, true),
        Ok(EarlyEnd::UsedUp)
    );
}

/// P-36, #843: see `docs/security/properties.md`.
#[test]
fn one_user_cannot_use_up_the_reserve() {
    let Some((s, lock, verifier)) = paused() else {
        return;
    };
    let before = counted(&s);
    lock.end_early(1000, 0, Pause::On, true).unwrap();
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| verifier.verify(1000, b"wrong"));
        }
    });
    let _ = verifier.verify(1000, b"wrong");
    assert!(counted(&s) > before, "the tries reached the TPM");
    assert!(counted(&s) <= before + 3, "{} {before}", counted(&s));
}

/// P-36, #843: see `docs/security/properties.md`.
#[test]
fn ending_a_pause_does_not_end_it_for_another_user() {
    let Some((_s, lock, verifier)) = paused() else {
        return;
    };
    lock.end_early(1000, 0, Pause::On, true).unwrap();
    assert_eq!(verifier.verify(1000, b"1234"), Ok(true));
    assert_eq!(verifier.verify(1001, b"1234"), Err(VerifyError));
    assert_eq!(verifier.held_back_for(1000), None);
    assert!(verifier.held_back_for(1001).is_some());
}

/// P-97, #836: see `docs/security/properties.md`.
#[test]
fn a_pause_that_was_ended_is_none_for_the_login_line() {
    use eggkeep_agent::unlock::loginline::pin_paused;
    let Some((s, lock, verifier)) = paused() else {
        return;
    };
    let holders = [1000, 1001];
    assert!(pin_paused(&holders, |uid| verifier
        .held_back_for(uid)
        .is_some()));
    lock.end_early(1000, 0, Pause::On, true).unwrap();
    lock.stop();
    // After a restart of the Agent the TPM's count is as high as before.
    let limits = Limits {
        max_attempts: 5,
        lockout_secs: 60,
        max_lockout_secs: 3600,
    };
    let file = PinLockFile::new(s.records.with_file_name("pause.toml"), me());
    let restarted = TpmVerifier::new(PinRecordStore::new(&s.records, me()), &s.socket)
        .with_pin_lock(Arc::new(PinLockService::start(file, limits)));
    assert!(restarted.held_back_for(1001).is_some());
    assert!(!pin_paused(&holders, |uid| restarted
        .held_back_for(uid)
        .is_some()));
}

/// P-36, #843: see `docs/security/properties.md`.
#[test]
fn the_last_try_before_the_limit_is_kept_after_an_early_end() {
    let Some((s, lock, verifier)) = paused() else {
        return;
    };
    let limits = || TpmClient::new(&s.socket).limits().unwrap();
    // One person after another uses up their three tries, until the provider stops.
    for uid in 2000.. {
        if limits().held_back_secs().is_some() {
            break;
        }
        verifier.enrol(uid, b"1234").unwrap();
        lock.end_early(uid, 0, Pause::On, true).unwrap();
        for _ in 0..3 {
            let _ = verifier.verify(uid, b"wrong");
        }
    }
    let last = limits();
    assert_eq!(last.counted, last.max_tries - 1);
    lock.end_early(1000, 0, Pause::On, true).unwrap();
    for pin in [&b"wrong"[..], b"1234"] {
        assert_eq!(verifier.verify(1000, pin), Err(VerifyError));
    }
    assert_eq!(limits().counted, last.counted);
    assert!(verifier.held_back_for(1000).is_some());
}
