//! The settings page's face calls (`HasFace`, `DeleteFace`, `TestFace`, `EnrolFace`; ADR-0027,
//! point 3; #315) on a real private bus, with a real PIN socket and PIN lock, against a stand-in
//! for the face helper: two sockets on threads that log each request line and answer as told.
//! What the real helper and Howdy do is tested in `linuxhello-face-helper` and in the
//! `confinement` job.

mod common;

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{call, connect, is_error, my_uid, next_within, pid, run, signals, Daemon};
use linuxhello_agent::bus::{serve_with_extras, Extras, Faces, PinChange};
use linuxhello_agent::methods::face::{infrared_required, FaceHelper};
use linuxhello_agent::methods::pin::enrol::PinEnrolment;
use linuxhello_agent::methods::pin::tpm::EnrolError;
use linuxhello_agent::methods::pin::{PinInbox, PinVerifier, VerifyError};
use linuxhello_agent::pinlock::service::{Limits, PinLockService};
use linuxhello_agent::pinlock::store::PinLockFile;
use linuxhello_agent::pinsocket::PinSocket;
use linuxhello_agent::policy::user_store::UserPolicyStore;
use linuxhello_agent::state::Config;
use zbus::connection::Builder;

/// The request lines the stand-in helper received, on either socket, in order.
type Heard = Arc<Mutex<Vec<String>>>;

/// What the stand-in answers to each verb; a verb that is not here gets no answer.
type Answers = Arc<Mutex<HashMap<&'static str, u8>>>;

/// Serves `socket` on a thread: each connection's line is logged and answered from `answers`.
fn stand_in(socket: &Path, heard: &Heard, answers: &Answers) {
    let listener = UnixListener::bind(socket).unwrap();
    let (heard, answers) = (Arc::clone(heard), Arc::clone(answers));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut line = String::new();
            let _ = BufReader::new(stream.try_clone().unwrap()).read_line(&mut line);
            let line = line.trim_end().to_string();
            heard.lock().unwrap().push(line.clone());
            let verb = line.split(' ').next().unwrap_or_default().to_string();
            let answer = answers.lock().unwrap().get(verb.as_str()).copied();
            if let Some(byte) = answer {
                let _ = stream.write_all(&[byte]);
            }
        }
    });
}

/// A stand-in for the PIN records in which the caller has a PIN.
#[derive(Default)]
struct Records(Mutex<HashSet<u32>>);

impl PinEnrolment for Records {
    fn has_pin(&self, uid: u32) -> bool {
        self.0.lock().unwrap().contains(&uid)
    }
    fn set(&self, uid: u32, _pin: &[u8]) -> Result<(), EnrolError> {
        self.0.lock().unwrap().insert(uid);
        Ok(())
    }
    fn change(&self, _uid: u32, _old: &[u8], _new: &[u8], _h: u32) -> Result<(), EnrolError> {
        Err(EnrolError::WrongPin)
    }
    fn forget(&self, uid: u32) -> Result<(), EnrolError> {
        self.0.lock().unwrap().remove(&uid);
        Ok(())
    }
}

/// A verifier that says whether the PIN is `1234`.
struct Right1234;

impl PinVerifier for Right1234 {
    fn available(&self, _uid: u32) -> bool {
        true
    }
    fn verify(&self, _uid: u32, pin: &[u8]) -> Result<bool, VerifyError> {
        Ok(pin == b"1234")
    }
}

/// The Agent with the face calls, the PIN socket and the PIN lock, and the stand-in helper.
struct World {
    /// Keeps the bus alive.
    daemon: Daemon,
    /// Keeps the service alive.
    _service: zbus::Connection,
    /// The PIN socket.
    pin_socket: PathBuf,
    /// What the helper heard.
    heard: Heard,
    /// What the helper answers.
    answers: Answers,
    /// The directory of every file.
    _dir: tempfile::TempDir,
}

/// The account name the Agent is told for a uid.
fn name_of(uid: u32) -> String {
    format!("user{uid}")
}

/// Starts the Agent; `with_helper` says whether the helper's sockets exist.
async fn world(with_helper: bool) -> World {
    let daemon = Daemon::start();
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let (check, enrol) = (dir.path().join("face.sock"), dir.path().join("enrol.sock"));
    let heard: Heard = Arc::default();
    let answers: Answers = Arc::new(Mutex::new(HashMap::from([
        ("has", 0),
        ("clear", 0),
        ("check", 0),
        ("add", 0),
    ])));
    if with_helper {
        stand_in(&check, &heard, &answers);
        stand_in(&enrol, &heard, &answers);
    }
    let pin_path = dir.path().join("pin.sock");
    let socket = Arc::new(PinSocket::bind(&pin_path, my_uid()).unwrap());
    let inbox = Arc::new(PinInbox::default());
    let sink = Arc::clone(&inbox);
    PinSocket::serve_forever(Arc::clone(&socket), move |s| {
        sink.deliver_to(&s.target, s.pin);
    });
    let lock = Arc::new(PinLockService::start(
        PinLockFile::new(dir.path().join("pinlock.toml"), my_uid()),
        Limits {
            max_attempts: 3,
            lockout_secs: 600,
            max_lockout_secs: 86_400,
        },
    ));
    let records = Arc::new(Records::default());
    records.0.lock().unwrap().insert(my_uid());
    let policies = UserPolicyStore::new(dir.path().join("users"));
    let policies_for_calls = policies.clone();
    let service = serve_with_extras(
        Builder::address(daemon.address.as_str()),
        Config::new(vec![]),
        Some(policies_for_calls),
        Extras {
            pin_socket: Some(socket),
            pin_lock: Some(lock),
            pin_change: Some(PinChange {
                inbox,
                enrolment: records as Arc<dyn PinEnrolment>,
            }),
            faces: Some(Faces {
                helper: FaceHelper::with_sockets(check, enrol),
                username_of: Arc::new(|uid| Some(name_of(uid))),
                verifier: Arc::new(Right1234),
                // The real rule over the test's policy store, in which nobody turned
                // `face_requires_ir` off: every check and recording asks for an infrared camera.
                infrared_required: Arc::new(move |uid| infrared_required(&policies.policy_of(uid))),
            }),
            ..Extras::default()
        },
    )
    .await
    .expect("serve the Agent");
    World {
        daemon,
        _service: service,
        pin_socket: pin_path,
        heard,
        answers,
        _dir: dir,
    }
}

/// Sends one frame carrying `pin` on the PIN socket and returns the reply byte.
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

/// Opens and subscribes to a prompt for the caller; returns its id.
async fn prompt(client: &zbus::Connection, name: &str) -> String {
    let id = pid(name);
    call(client, "OpenPrompt", &(id.as_str(), i64::from(my_uid())))
        .await
        .expect("open");
    call(client, "Subscribe", &(id.as_str(),))
        .await
        .expect("subscribe");
    id
}

/// Calls `member` on a new prompt, sends `pin` on the PIN socket when given, and returns the
/// `(result, reason)` of `Result` and the `EnrolProgress` steps heard before it.
async fn on_prompt(
    world: &World,
    client: &zbus::Connection,
    member: &str,
    pin: Option<&[u8]>,
) -> ((String, String), Vec<String>) {
    let id = prompt(client, member).await;
    let mut results = signals(client, "Result").await;
    let mut progress = signals(client, "EnrolProgress").await;
    call(client, member, &(id.as_str(),))
        .await
        .expect("the call starts");
    if let Some(pin) = pin {
        call(client, "ExpectPin", &(id.as_str(),))
            .await
            .expect("expect a PIN");
        send_pin(&world.pin_socket, pin);
    }
    let signal = next_within(&mut results, 5_000).await.expect("a Result");
    let (_p, result, reason, _s): (String, String, String, u32) =
        signal.body().deserialize().unwrap();
    let mut steps = Vec::new();
    while let Some(signal) = next_within(&mut progress, 100).await {
        let (_p, step, _d, _n): (String, String, u32, u32) = signal.body().deserialize().unwrap();
        steps.push(step);
    }
    ((result, reason), steps)
}

#[test]
fn has_face_asks_the_helper_about_the_caller_only() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        let reply = call(&client, "HasFace", &()).await.expect("an answer");
        assert!(reply.body().deserialize::<bool>().unwrap());
        world.answers.lock().unwrap().insert("has", 1);
        let reply = call(&client, "HasFace", &()).await.expect("an answer");
        assert!(!reply.body().deserialize::<bool>().unwrap());
        let me = name_of(my_uid());
        assert_eq!(
            *world.heard.lock().unwrap(),
            [format!("has {me}"), format!("has {me}")]
        );
        // Howdy missing (255) or no answer at all is Unavailable, never "no face".
        for answer in [Some(255), None] {
            match answer {
                Some(byte) => world.answers.lock().unwrap().insert("has", byte),
                None => world.answers.lock().unwrap().remove("has"),
            };
            let result = call(&client, "HasFace", &()).await;
            assert!(
                is_error(&result, "io.github.LinuxHello.Error.Unavailable"),
                "{answer:?}: {result:?}"
            );
        }
    });
}

#[test]
fn a_caller_deletes_only_its_own_face() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        call(&client, "DeleteFace", &()).await.expect("deleted");
        assert_eq!(
            *world.heard.lock().unwrap(),
            [format!("clear {}", name_of(my_uid()))]
        );
        world.answers.lock().unwrap().insert("clear", 255);
        let result = call(&client, "DeleteFace", &()).await;
        assert!(
            is_error(&result, "io.github.LinuxHello.Error.Unavailable"),
            "{result:?}"
        );
    });
}

#[test]
fn the_face_calls_without_the_helper_are_unavailable() {
    run(async {
        let world = world(false).await;
        let client = connect(&world.daemon).await;
        for member in ["HasFace", "DeleteFace"] {
            let result = call(&client, member, &()).await;
            assert!(
                is_error(&result, "io.github.LinuxHello.Error.Unavailable"),
                "{member}: {result:?}"
            );
        }
        assert_eq!(
            on_prompt(&world, &client, "TestFace", None).await.0,
            ("failure".to_string(), String::new())
        );
    });
}

#[test]
fn a_face_test_signs_nobody_in() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        // No PIN is asked; the helper is asked to check the caller's face, and the result is the
        // test's, on the caller's own prompt.
        for (code, expected) in [
            (0, ("success", "")),
            (11, ("failure", "not-recognised")),
            (13, ("failure", "too-dark")),
            (22, ("failure", "not-infrared")),
            (10, ("failure", "")),
            (255, ("failure", "")),
        ] {
            world.answers.lock().unwrap().insert("check", code);
            let (outcome, steps) = on_prompt(&world, &client, "TestFace", None).await;
            assert_eq!(
                outcome,
                (expected.0.to_string(), expected.1.to_string()),
                "answer {code}"
            );
            assert!(steps.is_empty(), "{steps:?}");
        }
        let me = name_of(my_uid());
        assert!(world
            .heard
            .lock()
            .unwrap()
            .iter()
            .all(|l| *l == format!("check {me} ir")));
        // A test is not a sign-in: no prompt was authenticated.
        let status = call(&client, "GetStatus", &()).await;
        assert!(status.is_ok(), "{status:?}");
    });
}

#[test]
fn a_face_test_on_a_prompt_that_is_not_the_callers_is_refused() {
    run(async {
        let world = world(true).await;
        let opener = connect(&world.daemon).await;
        let other = connect(&world.daemon).await;
        let id = prompt(&opener, "mine").await;
        let result = call(&other, "TestFace", &(id.as_str(),)).await;
        assert!(
            is_error(&result, "io.github.LinuxHello.Error.Denied"),
            "{result:?}"
        );
        assert!(world.heard.lock().unwrap().is_empty());
    });
}

#[test]
fn face_enrolment_asks_for_the_pin_first() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        let (outcome, steps) = on_prompt(&world, &client, "EnrolFace", Some(b"1234")).await;
        assert_eq!(outcome, ("success".to_string(), String::new()));
        assert_eq!(steps, ["waiting"]);
        assert_eq!(
            *world.heard.lock().unwrap(),
            [format!("add {} ir", name_of(my_uid()))]
        );
    });
}

#[test]
fn a_wrong_pin_records_no_face() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        let (outcome, steps) = on_prompt(&world, &client, "EnrolFace", Some(b"0000")).await;
        assert_eq!(outcome.0, "failure");
        assert!(steps.is_empty(), "{steps:?}");
        assert!(
            world.heard.lock().unwrap().is_empty(),
            "the helper was asked: {:?}",
            world.heard.lock().unwrap()
        );
    });
}

#[test]
fn a_face_recording_reports_why_it_failed() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        for (code, reason) in [
            (20, "no-face"),
            (21, "too-dark"),
            (22, "not-infrared"),
            (2, ""),
            (255, ""),
        ] {
            world.answers.lock().unwrap().insert("add", code);
            let (outcome, _) = on_prompt(&world, &client, "EnrolFace", Some(b"1234")).await;
            assert_eq!(
                outcome,
                ("failure".to_string(), reason.to_string()),
                "answer {code}"
            );
        }
    });
}

#[test]
fn the_face_calls_are_capabilities() {
    run(async {
        let world = world(true).await;
        let client = connect(&world.daemon).await;
        let reply = call(&client, "GetCapabilities", &()).await.expect("caps");
        let (_version, names): (u32, Vec<String>) = reply.body().deserialize().unwrap();
        for name in ["HasFace", "EnrolFace", "TestFace", "DeleteFace"] {
            assert!(names.iter().any(|n| n == name), "{name} missing: {names:?}");
        }
    });
}
