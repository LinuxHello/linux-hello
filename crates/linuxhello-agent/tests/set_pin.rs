//! `SetPin`, `ChangePin` and `SetPasskeyFile` on a real private bus and a real PIN socket, with an in-memory stand-in
//! for the TPM and one for the KeePassXC bridge: the calls, `ExpectPin`, the PINs on the socket and the `Result` signal.

mod common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{call, connect, is_error, my_uid, next_within, pid, run, signals, Daemon};
use linuxhello_agent::audit::{Audit, AuditSink, Event};
use linuxhello_agent::bus::{serve_with_extras, Extras, PinChange};
use linuxhello_agent::methods::pin::enrol::{PasskeyFiles, PinEnrolment};
use linuxhello_agent::methods::pin::tpm::EnrolError;
use linuxhello_agent::methods::pin::{PinInbox, PinVerifier, VerifyError};
use linuxhello_agent::pinlock::service::{Limits, PinLockService};
use linuxhello_agent::pinlock::store::PinLockFile;
use linuxhello_agent::pinsocket::{PinSocket, REPLY_ACCEPTED};
use linuxhello_agent::policy::user_store::UserPolicyStore;
use linuxhello_agent::state::Config;
use linuxhello_tpm_provider::wire::Password;
use zbus::connection::Builder;
use zeroize::Zeroizing;

/// A stand-in that keeps one PIN per user in memory, and the passwords it was given to seal.
#[derive(Default)]
struct Memory(Mutex<HashMap<u32, Vec<u8>>>, Mutex<HashMap<u32, Vec<u8>>>);

/// A stand-in for the bridge: the password of the one passkey file, if there is one, and how often it
/// was asked.
#[derive(Default)]
struct OneFile(Mutex<(Option<String>, u32)>);

impl PasskeyFiles for OneFile {
    fn set_up(&self, uid: u32, password: Zeroizing<String>) -> bool {
        assert_eq!(uid, my_uid());
        let mut file = self.0.lock().unwrap();
        file.1 += 1;
        *file.0.get_or_insert_with(|| password.to_string()) == *password
    }
}

impl PinEnrolment for Memory {
    fn has_pin(&self, uid: u32) -> bool {
        self.0.lock().unwrap().contains_key(&uid)
    }

    fn set(&self, uid: u32, pin: &[u8]) -> Result<(), EnrolError> {
        self.0.lock().unwrap().insert(uid, pin.to_vec());
        Ok(())
    }

    fn change(&self, uid: u32, old: &[u8], new: &[u8], _history: u32) -> Result<(), EnrolError> {
        let mut pins = self.0.lock().unwrap();
        match pins.get_mut(&uid) {
            Some(current) if current.as_slice() == old => {
                *current = new.to_vec();
                Ok(())
            }
            Some(_) => Err(EnrolError::WrongPin),
            None => Err(EnrolError::NotEnrolled),
        }
    }

    fn seal_file_password(
        &self,
        uid: u32,
        pin: &[u8],
        password: Password,
    ) -> Result<(), EnrolError> {
        if self.0.lock().unwrap().get(&uid).map(Vec::as_slice) != Some(pin) {
            return Err(EnrolError::WrongPin);
        }
        let sealed = password.as_bytes().to_vec();
        self.1.lock().unwrap().insert(uid, sealed);
        Ok(())
    }
}

impl PinVerifier for Memory {
    fn available(&self, uid: u32) -> bool {
        self.has_pin(uid)
    }

    fn verify(&self, uid: u32, pin: &[u8]) -> Result<bool, VerifyError> {
        Ok(self.0.lock().unwrap().get(&uid).is_some_and(|p| p == pin))
    }
}

/// An audit sink that keeps what it is given.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Event>>>);

impl AuditSink for Recorder {
    fn record(&self, event: &Event) {
        self.0.lock().unwrap().push(event.clone());
    }
}

/// Sends one frame carrying `pin` on the socket and returns the reply byte.
fn send_pin(path: &Path, pin: &[u8]) -> u8 {
    let mut stream = UnixStream::connect(path).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut bytes = u16::try_from(pin.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(pin);
    drop(stream.write_all(&bytes));
    drop(stream.shutdown(std::net::Shutdown::Write));
    let mut reply = [9_u8; 1];
    stream.read_exact(&mut reply).expect("one byte of reply");
    reply[0]
}

/// The Agent with the PIN-change path wired as `main` does.
struct World {
    daemon: Daemon,
    _service: zbus::Connection,
    socket: std::path::PathBuf,
    memory: Arc<Memory>,
    file: Arc<OneFile>,
    audit: Recorder,
    id: String,
    _dir: tempfile::TempDir,
}

async fn world() -> World {
    let daemon = Daemon::start();
    let dir = private_tempdir();
    let socket_path = dir.path().join("pin.sock");
    let socket = Arc::new(PinSocket::bind(&socket_path, my_uid()).unwrap());
    let inbox = Arc::new(PinInbox::default());
    let sink = Arc::clone(&inbox);
    PinSocket::serve_forever(Arc::clone(&socket), move |s| {
        sink.deliver_to(&s.target, s.pin);
    });
    let lock = Arc::new(PinLockService::start(
        PinLockFile::new(dir.path().join("pinlock.toml"), my_uid()),
        Limits {
            max_attempts: 2,
            lockout_secs: 600,
            max_lockout_secs: 86_400,
        },
    ));
    let memory = Arc::new(Memory::default());
    let file = Arc::new(OneFile::default());
    let audit = Recorder::default();
    let service = serve_with_extras(
        Builder::address(daemon.address.as_str()),
        Config::new(vec![]),
        Some(UserPolicyStore::new(dir.path().join("users"))),
        Extras {
            audit: Some(Audit::new(Box::new(audit.clone()))),
            pin_socket: Some(socket),
            pin_lock: Some(lock),
            pin_change: Some(PinChange {
                inbox,
                enrolment: Arc::clone(&memory) as Arc<dyn PinEnrolment>,
            }),
            pin_verifier: Some(Arc::clone(&memory) as Arc<dyn PinVerifier>),
            passkey_files: Some(Arc::clone(&file) as Arc<dyn PasskeyFiles>),
            ..Extras::default()
        },
    )
    .await
    .expect("serve the Agent");
    World {
        daemon,
        _service: service,
        socket: socket_path,
        memory,
        file,
        audit,
        id: pid("p1"),
        _dir: dir,
    }
}

/// Opens the prompt of `world` and subscribes to it.
async fn open(client: &zbus::Connection, world: &World) {
    call(
        client,
        "OpenPrompt",
        &(world.id.as_str(), i64::from(my_uid())),
    )
    .await
    .expect("open the prompt");
    call(client, "Subscribe", &(world.id.as_str(),))
        .await
        .expect("subscribe");
}

/// Announces one PIN and sends it.
async fn announce_and_send(client: &zbus::Connection, world: &World, pin: &[u8]) {
    announce_and_send_on(client, &world.id, world, pin).await;
}

/// Announces one PIN for the prompt `id` and sends it. Both connections of a test are one process,
/// and the socket keeps one announcement per process, so each PIN is announced and sent before
/// the next is announced.
async fn announce_and_send_on(client: &zbus::Connection, id: &str, world: &World, pin: &[u8]) {
    call(client, "ExpectPin", &(id,))
        .await
        .expect("expect a PIN");
    assert_eq!(send_pin(&world.socket, pin), REPLY_ACCEPTED);
}

/// Opens the prompt `id` as `client` and subscribes to it.
async fn open_prompt(client: &zbus::Connection, id: &str) {
    call(client, "OpenPrompt", &(id, i64::from(my_uid())))
        .await
        .expect("open the prompt");
    call(client, "Subscribe", &(id,)).await.expect("subscribe");
}

/// The `(result, reason, seconds)` of the next `Result` signal.
async fn result_of(heard: &mut zbus::MessageStream) -> (String, String, u32) {
    let signal = next_within(heard, 5_000).await.expect("a Result signal");
    let (_prompt, result, reason, seconds): (String, String, String, u32) =
        signal.body().deserialize().expect("the signal");
    (result, reason, seconds)
}

#[test]
fn set_pin_enrols_the_user_and_set_pin_twice_is_refused() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;

        // ChangePin needs a PIN to change.
        let early = call(&client, "ChangePin", &(world.id.as_str(),)).await;
        assert!(
            is_error(&early, "io.github.LinuxHello.Error.InvalidArgument"),
            "{early:?}"
        );

        call(&client, "SetPin", &(world.id.as_str(),))
            .await
            .expect("set a PIN");
        announce_and_send(&client, &world, b"123456").await;
        assert_eq!(
            result_of(&mut heard).await,
            ("success".to_string(), String::new(), 0)
        );
        assert!(world.memory.has_pin(my_uid()));

        let again = call(&client, "SetPin", &(world.id.as_str(),)).await;
        assert!(
            is_error(&again, "io.github.LinuxHello.Error.InvalidArgument"),
            "{again:?}"
        );
    });
}

#[test]
fn a_pin_that_breaks_the_policys_character_rules_ends_in_failure_and_writes_nothing() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;
        // The default policy requires a digit.
        call(&client, "SetPin", &(world.id.as_str(),))
            .await
            .expect("set a PIN");
        announce_and_send(&client, &world, b"abcdefgh").await;
        let outcome = result_of(&mut heard).await;
        assert_eq!(outcome.0, "failure");
        assert!(!world.memory.has_pin(my_uid()));
    });
}

#[test]
fn change_pin_needs_the_current_pin_and_counts_a_wrong_one() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;
        world.memory.set(my_uid(), b"123456").unwrap();

        call(&client, "ChangePin", &(world.id.as_str(),))
            .await
            .expect("change the PIN");
        announce_and_send(&client, &world, b"000000").await;
        announce_and_send(&client, &world, b"567890").await;
        let first = result_of(&mut heard).await;
        assert_eq!(
            first,
            ("failure".to_string(), "not-recognised".to_string(), 0)
        );
        assert_eq!(world.memory.0.lock().unwrap()[&my_uid()], b"123456");

        call(&client, "ChangePin", &(world.id.as_str(),))
            .await
            .expect("change the PIN again");
        announce_and_send(&client, &world, b"123456").await;
        announce_and_send(&client, &world, b"567890").await;
        let second = result_of(&mut heard).await;
        assert_eq!(second.0, "success");
        assert_eq!(world.memory.0.lock().unwrap()[&my_uid()], b"567890");
    });
}

#[test]
fn a_pin_for_another_user_is_never_set() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        // A prompt that is for another user: only that user's own call could set a PIN for it.
        let other = i64::from(my_uid()) + 1;
        let opened = call(&client, "OpenPrompt", &(world.id.as_str(), other)).await;
        if opened.is_ok() {
            let denied = call(&client, "SetPin", &(world.id.as_str(),)).await;
            assert!(
                is_error(&denied, "io.github.LinuxHello.Error.Denied")
                    || is_error(&denied, "io.github.LinuxHello.Error.InvalidArgument"),
                "{denied:?}"
            );
        }
        assert!(!world.memory.has_pin(my_uid() + 1));
    });
}

#[test]
fn set_pin_and_change_pin_are_listed_in_capabilities() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        let reply = call(&client, "GetCapabilities", &())
            .await
            .expect("capabilities");
        let listed: (u32, Vec<String>) = reply.body().deserialize().expect("the reply");
        for member in ["SetPin", "ChangePin"] {
            assert!(
                listed.1.iter().any(|m| m == member),
                "{member} missing: {listed:?}"
            );
        }
    });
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

#[test]
fn a_pin_typed_at_one_prompt_never_reaches_a_change_pin_on_another() {
    // Review finding R-01 (#344, P-46). V is the person's real prompt Y and has a PIN change
    // running (the way a settings page does); A is a program of the same user that opened prompt
    // X and started its own `ChangePin` after V's. The PINs V types at Y must reach Y and only Y.
    run(async {
        let world = world().await;
        let victim = connect(&world.daemon).await;
        let attacker = connect(&world.daemon).await;
        let (y, x) = (pid("a1"), pid("a2"));
        world.memory.set(my_uid(), b"123456").unwrap();
        open_prompt(&victim, &y).await;
        open_prompt(&attacker, &x).await;
        let mut heard_victim = signals(&victim, "Result").await;
        let mut heard_attacker = signals(&attacker, "Result").await;
        call(&victim, "ChangePin", &(y.as_str(),))
            .await
            .expect("V changes the PIN");
        call(&attacker, "ChangePin", &(x.as_str(),))
            .await
            .expect("A starts a change after V");

        // V types its current PIN and a new one at Y.
        announce_and_send_on(&victim, &y, &world, b"123456").await;
        announce_and_send_on(&victim, &y, &world, b"567890").await;
        assert_eq!(result_of(&mut heard_victim).await.0, "success");
        assert_eq!(world.memory.0.lock().unwrap()[&my_uid()], b"567890");
        // A heard nothing for X from V's PINs, and the PIN was never changed to one A chose.
        assert!(
            next_within(&mut heard_attacker, 500).await.is_none(),
            "A's job took a PIN that was typed at another prompt"
        );

        // A's own PINs, with a wrong current PIN, end X in a failure that counts one wrong PIN.
        announce_and_send_on(&attacker, &x, &world, b"000000").await;
        announce_and_send_on(&attacker, &x, &world, b"999999").await;
        assert_eq!(
            result_of(&mut heard_attacker).await,
            ("failure".to_string(), "not-recognised".to_string(), 0)
        );
        assert_eq!(world.memory.0.lock().unwrap()[&my_uid()], b"567890");
    });
}

#[test]
fn a_job_on_another_prompt_does_not_end_the_job_that_waits() {
    run(async {
        let world = world().await;
        let victim = connect(&world.daemon).await;
        let attacker = connect(&world.daemon).await;
        let (y, x) = (pid("b1"), pid("b2"));
        world.memory.set(my_uid(), b"123456").unwrap();
        open_prompt(&victim, &y).await;
        open_prompt(&attacker, &x).await;
        let mut heard_victim = signals(&victim, "Result").await;
        call(&victim, "ChangePin", &(y.as_str(),))
            .await
            .expect("V changes the PIN");
        // A starts a job on its own prompt and ends it again.
        call(&attacker, "ChangePin", &(x.as_str(),))
            .await
            .expect("A starts a change");
        call(&attacker, "ClosePrompt", &(x.as_str(),))
            .await
            .expect("A closes its prompt");
        async_io::Timer::after(Duration::from_millis(300)).await;

        // V's PINs still complete the change on Y.
        announce_and_send_on(&victim, &y, &world, b"123456").await;
        announce_and_send_on(&victim, &y, &world, b"567890").await;
        assert_eq!(result_of(&mut heard_victim).await.0, "success");
        assert_eq!(world.memory.0.lock().unwrap()[&my_uid()], b"567890");
    });
}

/// The caller's stored policy layer, read over the bus.
async fn stored_layer(client: &zbus::Connection) -> String {
    call(client, "GetUserPolicy", &())
        .await
        .expect("get the policy")
        .body()
        .deserialize()
        .expect("the policy")
}

/// A layer that switches biometrics off.
fn no_biometrics() -> String {
    format!("[methods]\n{}\n", "biometrics_allowed = false")
}

/// Calls `SetUserPolicy` on the prompt of `world` with `text`.
async fn set_policy(
    client: &zbus::Connection,
    world: &World,
    text: &str,
) -> zbus::Result<zbus::Message> {
    call(client, "SetUserPolicy", &(world.id.as_str(), text)).await
}

#[test]
fn user_policy_change_without_fresh_verification_is_refused() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        open(&client, &world).await;
        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("the change starts");
        call(&client, "ClosePrompt", &(world.id.as_str(),))
            .await
            .expect("close the prompt");
        async_io::Timer::after(Duration::from_millis(300)).await;
        assert_eq!(stored_layer(&client).await, "");
    });
}

#[test]
fn a_policy_change_with_the_right_pin_is_stored_and_ends_in_success() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;

        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("the change starts");
        announce_and_send(&client, &world, b"123456").await;
        assert_eq!(
            result_of(&mut heard).await,
            ("success".to_string(), String::new(), 0)
        );
        assert_eq!(stored_layer(&client).await, no_biometrics());

        set_policy(&client, &world, "")
            .await
            .expect("the removal starts");
        announce_and_send(&client, &world, b"123456").await;
        assert_eq!(result_of(&mut heard).await.0, "success");
        assert_eq!(stored_layer(&client).await, "");
    });
}

#[test]
fn a_wrong_pin_stores_no_policy_and_counts() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;

        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("the change starts");
        announce_and_send(&client, &world, b"000000").await;
        assert_eq!(
            result_of(&mut heard).await,
            ("failure".to_string(), "not-recognised".to_string(), 0)
        );
        assert_eq!(stored_layer(&client).await, "");

        // The world allows two wrong PINs: the second locks the user out.
        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("the change starts again");
        announce_and_send(&client, &world, b"000000").await;
        assert_eq!(result_of(&mut heard).await.0, "locked-out");

        // Locked out, even the right PIN stores nothing.
        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("the change starts a third time");
        announce_and_send(&client, &world, b"123456").await;
        assert_eq!(result_of(&mut heard).await.0, "locked-out");
        assert_eq!(stored_layer(&client).await, "");
    });
}

#[test]
fn a_policy_text_the_schema_refuses_is_refused_before_any_pin() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        open(&client, &world).await;
        let typo = format!("[methods]\n{}\n", "biometrics_alowed = false");
        let refused = set_policy(&client, &world, &typo).await;
        assert!(
            is_error(&refused, "io.github.LinuxHello.Error.InvalidPolicy"),
            "{refused:?}"
        );
        let text = common::error_text(&refused).expect("the error carries a text");
        assert!(text.contains("biometrics_alowed"), "{text}");
        // No job started: the prompt takes a valid change at once.
        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("a valid change starts on the same prompt");
    });
}

#[test]
fn a_policy_that_leaves_a_context_unusable_ends_in_failure_after_the_pin() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;
        let unusable = format!(
            "[context.sudo]\n{}\n{}\n",
            "methods = [\"pin\"]", "factors = 2"
        );
        set_policy(&client, &world, &unusable)
            .await
            .expect("the text parses, so the change starts");
        announce_and_send(&client, &world, b"123456").await;
        assert_eq!(result_of(&mut heard).await.0, "failure");
        assert_eq!(stored_layer(&client).await, "");
    });
}

#[test]
fn a_policy_change_needs_the_callers_own_prompt_and_a_pin() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        // No PIN yet.
        open(&client, &world).await;
        let no_pin = set_policy(&client, &world, &no_biometrics()).await;
        assert!(
            is_error(&no_pin, "io.github.LinuxHello.Error.InvalidArgument"),
            "{no_pin:?}"
        );
        // A prompt that was never opened.
        world.memory.set(my_uid(), b"123456").unwrap();
        let unopened = pid("never");
        let denied = call(
            &client,
            "SetUserPolicy",
            &(unopened.as_str(), no_biometrics().as_str()),
        )
        .await;
        assert!(
            is_error(&denied, "io.github.LinuxHello.Error.Denied"),
            "{denied:?}"
        );
        assert_eq!(stored_layer(&client).await, "");
    });
}

#[test]
fn the_one_argument_form_of_set_user_policy_is_refused() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        let old = call(&client, "SetUserPolicy", &(no_biometrics(),)).await;
        assert!(old.is_err(), "{old:?}");
        assert_eq!(stored_layer(&client).await, "");
    });
}

#[test]
fn a_policy_change_is_audited_as_a_policy_change() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), b"123456").unwrap();
        open(&client, &world).await;
        let mut heard = signals(&client, "Result").await;
        set_policy(&client, &world, &no_biometrics())
            .await
            .expect("the change starts");
        announce_and_send(&client, &world, b"123456").await;
        assert_eq!(result_of(&mut heard).await.0, "success");
        async_io::Timer::after(Duration::from_millis(200)).await;
        let words: Vec<String> = world
            .audit
            .0
            .lock()
            .unwrap()
            .iter()
            .flat_map(Event::fields)
            .map(|(_, value)| value)
            .collect();
        assert!(words.iter().any(|w| w == "policy_change"), "{words:?}");
        assert!(!words.iter().any(|w| w == "pin_change"), "{words:?}");
    });
}

/// The PIN and the file's password in the tests below.
const PIN: &[u8] = b"123456";
const FILE_PASSWORD: &str = "correct horse battery";

/// Runs `SetPasskeyFile` with `secrets`, each announced and sent on the socket in this order.
async fn set_up_file(client: &zbus::Connection, world: &World, secrets: &[&[u8]]) -> [String; 2] {
    let mut heard = signals(client, "Result").await;
    call(client, "SetPasskeyFile", &(world.id.as_str(),))
        .await
        .expect("the set-up starts");
    for secret in secrets {
        announce_and_send(client, world, secret).await;
    }
    let (result, reason, _) = result_of(&mut heard).await;
    [result, reason]
}

impl World {
    /// The password that was sealed for the caller.
    fn sealed(&self) -> Option<Vec<u8>> {
        self.memory.1.lock().unwrap().get(&my_uid()).cloned()
    }

    /// How often the bridge was asked.
    fn asked(&self) -> u32 {
        self.file.0.lock().unwrap().1
    }
}

/// P-87: see `docs/security/properties.md`.
#[test]
fn set_passkey_file_needs_the_pin_first() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        let without_pin = call(&client, "SetPasskeyFile", &(world.id.as_str(),)).await;
        assert!(
            is_error(&without_pin, "io.github.LinuxHello.Error.InvalidArgument"),
            "{without_pin:?}"
        );
        world.memory.set(my_uid(), PIN).unwrap();
        // The password alone is taken for the PIN: a wrong one, which counts.
        let wrong = set_up_file(&client, &world, &[FILE_PASSWORD.as_bytes()]).await;
        assert_eq!(wrong, ["failure", "not-recognised"]);
        assert_eq!((world.asked(), world.sealed()), (0, None));
        // The world's limit is two wrong PINs, in the same counter as a sign-in.
        let locked = set_up_file(&client, &world, &[b"000000"]).await;
        assert_eq!(locked[0], "locked-out");
        assert_eq!((world.asked(), world.sealed()), (0, None));
    });
}

#[test]
fn the_pin_and_then_the_password_set_up_the_file() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        world.memory.set(my_uid(), PIN).unwrap();
        // As it was typed: a PIN would lose the wide digits to normalisation.
        let password = "１２ \u{e9}e\u{301} ";
        let done = set_up_file(&client, &world, &[PIN, password.as_bytes()]).await;
        assert_eq!(done, ["success", ""]);
        assert_eq!(world.sealed().as_deref(), Some(password.as_bytes()));
        let file = world.file.0.lock().unwrap().0.clone();
        assert_eq!(file.as_deref(), Some(password));
    });
}

/// P-87: see `docs/security/properties.md`.
#[test]
fn a_password_that_does_not_open_the_file_is_not_kept() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        world.memory.set(my_uid(), PIN).unwrap();
        let done = set_up_file(&client, &world, &[PIN, FILE_PASSWORD.as_bytes()]).await;
        assert_eq!(done, ["success", ""]);
        // More often than the limit of wrong PINs: a wrong password counts nothing.
        for _ in 0..3 {
            let wrong = set_up_file(&client, &world, &[PIN, b"another"]).await;
            assert_eq!(wrong, ["failure", ""]);
            assert_eq!(world.sealed().as_deref(), Some(FILE_PASSWORD.as_bytes()));
        }
        let again = set_up_file(&client, &world, &[PIN, FILE_PASSWORD.as_bytes()]).await;
        assert_eq!(again, ["success", ""]);
    });
}

#[test]
fn a_password_that_is_too_long_or_not_text_is_refused() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        world.memory.set(my_uid(), PIN).unwrap();
        for bad in [&[b'a'; 129][..], &[0xff, 0xfe]] {
            let refused = set_up_file(&client, &world, &[PIN, bad]).await;
            assert_eq!(refused, ["failure", ""]);
        }
        assert_eq!((world.asked(), world.sealed()), (0, None));
        let longest = [b'a'; 128];
        let done = set_up_file(&client, &world, &[PIN, &longest]).await;
        assert_eq!(done, ["success", ""]);
    });
}

/// P-31 for the file's password: a monitor sees every message on the bus, and no secret in any.
#[test]
fn the_file_password_is_never_a_dbus_message_body() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        open(&client, &world).await;
        world.memory.set(my_uid(), PIN).unwrap();
        let monitor = connect(&world.daemon).await;
        let mut seen = zbus::MessageStream::from(&monitor);
        monitor
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus.Monitoring"),
                "BecomeMonitor",
                &(Vec::<String>::new(), 0_u32),
            )
            .await
            .expect("a monitor");
        let done = set_up_file(&client, &world, &[PIN, FILE_PASSWORD.as_bytes()]).await;
        assert_eq!(done, ["success", ""]);
        let (mut calls, mut results) = (0, 0);
        while let Some(message) = next_within(&mut seen, 500).await {
            let bytes = message.data().bytes().to_vec();
            for secret in [PIN, FILE_PASSWORD.as_bytes()] {
                assert!(!bytes.windows(secret.len()).any(|part| part == secret));
            }
            let header = message.header();
            let member = header.member().map(|m| m.as_str().to_owned());
            calls += u32::from(member.as_deref() == Some("SetPasskeyFile"));
            results += u32::from(member.as_deref() == Some("Result"));
        }
        // Or the test would pass on nothing.
        assert!(
            calls >= 1 && results >= 1,
            "{calls} calls, {results} results"
        );
    });
}

#[test]
fn only_the_opener_of_the_prompt_sets_up_the_passkey_file() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        world.memory.set(my_uid(), PIN).unwrap();
        // Another program of the same person did not open this prompt.
        open(&client, &world).await;
        let other = connect(&world.daemon).await;
        let denied = call(&other, "SetPasskeyFile", &(world.id.as_str(),)).await;
        assert!(
            is_error(&denied, "io.github.LinuxHello.Error.Denied"),
            "{denied:?}"
        );
        assert_eq!(world.asked(), 0);
    });
}

#[test]
fn set_passkey_file_is_listed_in_capabilities_and_audited_by_its_own_name() {
    run(async {
        let world = world().await;
        let client = connect(&world.daemon).await;
        let reply = call(&client, "GetCapabilities", &()).await.unwrap();
        let listed: (u32, Vec<String>) = reply.body().deserialize().unwrap();
        assert!(listed.1.iter().any(|m| m == "SetPasskeyFile"));
        world.memory.set(my_uid(), PIN).unwrap();
        open(&client, &world).await;
        set_up_file(&client, &world, &[PIN, FILE_PASSWORD.as_bytes()]).await;
        async_io::Timer::after(Duration::from_millis(200)).await;
        let audit = world.audit.0.lock().unwrap();
        let words: Vec<String> = audit
            .iter()
            .flat_map(Event::fields)
            .map(|(_, value)| value)
            .collect();
        assert!(words.iter().any(|w| w == "passkey_file"), "{words:?}");
        assert!(!words.iter().any(|w| w.contains(FILE_PASSWORD)));
    });
}
