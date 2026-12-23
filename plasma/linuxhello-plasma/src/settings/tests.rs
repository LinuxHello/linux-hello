//! Tests of the settings page's calls against a fake Agent on a private bus and a fake PIN socket.

use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use super::*;
use crate::testbus::Daemon;

/// The errors the fake Agent answers with, named as the Agent's are.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.LinuxHello.Error")]
enum FakeError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Denied(String),
    Unavailable(String),
    Damaged(String),
}

/// Every call the fake Agent got, as "Member args".
type Calls = Arc<Mutex<Vec<String>>>;

/// An Agent that answers the settings calls with fixed values and records every call.
struct FakeAgent {
    calls: Calls,
    deny_pin_state: bool,
    /// What `HasFace` answers; `None` is `Unavailable` (no face helper or no Howdy).
    face: Option<bool>,
    /// What `ListPasskeyWebsites` answers; `None` is `Damaged` (a list that cannot be trusted).
    websites: Option<Vec<String>>,
}

#[zbus::interface(name = "io.github.LinuxHello.Agent1")]
impl FakeAgent {
    async fn get_status(&self) -> Vec<(String, String, String)> {
        self.calls.lock().unwrap().push("GetStatus".into());
        vec![("tpm-cleared".into(), "severe".into(), "The TPM …".into())]
    }
    async fn get_pin_state(&self) -> Result<(bool, u64), FakeError> {
        self.calls.lock().unwrap().push("GetPinState".into());
        if self.deny_pin_state {
            Err(FakeError::Denied("no".into()))
        } else {
            Ok((true, 1_700_000_000))
        }
    }
    async fn get_pin_rules(&self) -> (u32, u32, Vec<String>, Vec<String>) {
        self.calls.lock().unwrap().push("GetPinRules".into());
        (6, 127, vec!["digit".into()], vec![])
    }
    async fn get_effective_policy(&self) -> (String, Vec<String>) {
        self.calls.lock().unwrap().push("GetEffectivePolicy".into());
        ("[context.sudo]\n".into(), vec!["context.login".into()])
    }
    async fn get_user_policy(&self) -> String {
        self.calls.lock().unwrap().push("GetUserPolicy".into());
        "# mine\n".into()
    }
    async fn set_user_policy(&self, id: &str, text: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("SetUserPolicy {id} {text}"));
    }
    async fn open_prompt(&self, id: &str, subject: i64) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("OpenPrompt {id} {subject}"));
    }
    async fn subscribe(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("Subscribe {id}"));
    }
    async fn change_pin(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("ChangePin {id}"));
    }
    async fn set_pin(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("SetPin {id}"));
    }
    async fn set_passkey_file(&self, id: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("SetPasskeyFile {id}"));
    }
    async fn expect_pin(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("ExpectPin {id}"));
    }
    async fn close_prompt(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("ClosePrompt {id}"));
    }
    async fn has_face(&self) -> Result<bool, FakeError> {
        self.calls.lock().unwrap().push("HasFace".into());
        self.face
            .ok_or_else(|| FakeError::Unavailable("no Howdy".into()))
    }
    async fn enrol_face(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("EnrolFace {id}"));
    }
    async fn test_face(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("TestFace {id}"));
    }
    async fn delete_face(&self) {
        self.calls.lock().unwrap().push("DeleteFace".into());
    }
    async fn list_fingerprints(&self) -> Vec<String> {
        self.calls.lock().unwrap().push("ListFingerprints".into());
        vec!["right-index-finger".into()]
    }
    async fn list_passkey_websites(&self) -> Result<Vec<String>, FakeError> {
        self.calls
            .lock()
            .unwrap()
            .push("ListPasskeyWebsites".into());
        self.websites
            .clone()
            .ok_or_else(|| FakeError::Damaged("the list".into()))
    }
    async fn enrol_fingerprint(&self, id: &str, finger: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("EnrolFingerprint {id} {finger}"));
    }
    async fn delete_fingerprint(&self, finger: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("DeleteFingerprint {finger}"));
    }
    async fn reset(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("Reset {id}"));
    }
}

/// The daemon, the fake Agent's connection, its record of calls, and a client connection.
async fn setup(daemon: &Daemon, deny_pin_state: bool) -> (Connection, Calls, Connection) {
    setup_with_face(daemon, deny_pin_state, Some(true)).await
}

/// The websites the fake Agent lists, unless a test says otherwise.
fn two_websites() -> Option<Vec<String>> {
    Some(vec!["bank.example".into(), "example.org".into()])
}

/// As [`setup`], with `HasFace` answering `face` (`None`: `Unavailable`).
async fn setup_with_face(
    daemon: &Daemon,
    deny_pin_state: bool,
    face: Option<bool>,
) -> (Connection, Calls, Connection) {
    setup_with(daemon, deny_pin_state, face, two_websites()).await
}

/// As [`setup_with_face`], with `ListPasskeyWebsites` answering `websites` (`None`: `Damaged`).
async fn setup_with(
    daemon: &Daemon,
    deny_pin_state: bool,
    face: Option<bool>,
    websites: Option<Vec<String>>,
) -> (Connection, Calls, Connection) {
    let calls: Calls = Arc::default();
    let agent = zbus::connection::Builder::address(daemon.address.as_str())
        .name(AGENT_BUS_NAME)
        .serve_at(
            AGENT_OBJECT_PATH,
            FakeAgent {
                calls: Arc::clone(&calls),
                deny_pin_state,
                face,
                websites,
            },
        )
        .build()
        .await
        .unwrap();
    let client = zbus::connection::Builder::address(daemon.address.as_str())
        .build()
        .await
        .unwrap();
    (agent, calls, client)
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn settings_read_only_the_callers_own_state() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, false).await;
        let snapshot = read_all(&client).await;
        assert_eq!(snapshot.error, "");
        assert_eq!(snapshot.pin, r#"{"changedAt":1700000000,"set":true}"#);
        assert!(snapshot.status.contains("tpm-cleared"));
        assert!(snapshot.rules.contains(r#""min":6"#));
        assert!(snapshot.policy.contains("context.login"));
        assert_eq!(snapshot.user_policy, "# mine\n");
        assert_eq!(snapshot.face, r#"{"has":true}"#);
        assert_eq!(snapshot.fingers, r#"["right-index-finger"]"#);
        assert_eq!(snapshot.websites, r#"["bank.example","example.org"]"#);
        // No call names a user: the Agent answers each for the caller alone (ADR-0027).
        let calls = calls.lock().unwrap();
        assert_eq!(
            *calls,
            [
                "GetStatus",
                "GetPinState",
                "GetPinRules",
                "GetEffectivePolicy",
                "GetUserPolicy",
                "HasFace",
                "ListFingerprints",
                "ListPasskeyWebsites"
            ]
        );
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn a_website_list_that_cannot_be_read_is_null_never_empty() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup_with(&daemon, false, Some(true), None).await;
        let snapshot = read_all(&client).await;
        assert_eq!(snapshot.websites, "null");
        // The page says so where it shows the list; the rest of the page works.
        assert_eq!(snapshot.error, "");
        assert_eq!(snapshot.fingers, r#"["right-index-finger"]"#);
    });
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup_with(&daemon, false, Some(true), Some(vec![])).await;
        assert_eq!(read_all(&client).await.websites, "[]");
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn a_refused_call_is_shown_as_its_error_name() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup(&daemon, true).await;
        let snapshot = read_all(&client).await;
        assert_eq!(snapshot.error, "Denied");
        assert_eq!(snapshot.pin, "null");
        // One refusal hides nothing else.
        assert!(snapshot.status.contains("tpm-cleared"));
        assert_eq!(snapshot.user_policy, "# mine\n");
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn saving_the_policy_sends_the_toml_unchanged_and_the_pin_only_over_the_pin_socket() {
    let daemon = Daemon::start();
    let dir = std::env::temp_dir().join(format!("lh-settings-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("pin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let got = Arc::clone(&received);
    let pins = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut frame = Vec::new();
        stream.read_to_end(&mut frame).unwrap();
        got.lock().unwrap().push(frame[2..].to_vec());
        stream.write_all(&[0]).unwrap();
    });
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        let text = "[context.sudo]\nmethods = [\"pin\"] # ünïcode\n";
        let answer = answer_when_called(agent, Arc::clone(&calls), "ExpectPin", ("success", ""));
        let outcome = write_policy_flow(
            &client,
            &socket,
            1000,
            text,
            Zeroizing::new(b"246810".to_vec()),
        )
        .await;
        let _agent = answer.join().unwrap();
        pins.join().unwrap();
        assert_eq!(outcome, Ok(()));
        assert_eq!(*received.lock().unwrap(), [b"246810".to_vec()]);
        let calls = calls.lock().unwrap();
        assert!(
            calls.iter().all(|c| !c.contains("246810")),
            "the PIN was on the bus: {calls:?}"
        );
        let members: Vec<&str> = calls.iter().map(|c| c.split(' ').next().unwrap()).collect();
        assert_eq!(
            members,
            [
                "OpenPrompt",
                "Subscribe",
                "SetUserPolicy",
                "ExpectPin",
                "ClosePrompt"
            ]
        );
        let set = calls
            .iter()
            .find(|c| c.starts_with("SetUserPolicy "))
            .unwrap();
        assert!(set.ends_with(&format!(" {text}")), "{set:?}");
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn a_pin_goes_only_over_the_pin_socket_and_never_on_the_bus() {
    let daemon = Daemon::start();
    let dir = std::env::temp_dir().join(format!("lh-settings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("pin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        // The fake PIN socket: records each PIN, accepts it, and after the second one the fake
        // Agent reports the prompt's result.
        let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let got = Arc::clone(&received);
        let record = Arc::clone(&calls);
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut frame = Vec::new();
                stream.read_to_end(&mut frame).unwrap();
                got.lock().unwrap().push(frame[2..].to_vec());
                stream.write_all(&[0]).unwrap();
            }
            let id = record
                .lock()
                .unwrap()
                .iter()
                .find_map(|c| {
                    c.strip_prefix("OpenPrompt ")
                        .map(|r| r.split(' ').next().unwrap().to_string())
                })
                .unwrap();
            futures_lite::future::block_on(agent.emit_signal(
                None::<&str>,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                "Result",
                &(id.as_str(), "success", "", 0_u32),
            ))
            .unwrap();
            agent
        });
        let outcome = pin_flow(
            &client,
            &socket,
            1000,
            Some(Zeroizing::new(b"1357".to_vec())),
            Zeroizing::new(b"246810".to_vec()),
        )
        .await;
        let _agent = server.join().unwrap();
        assert_eq!(outcome, Ok(()));
        assert_eq!(
            *received.lock().unwrap(),
            [b"1357".to_vec(), b"246810".to_vec()]
        );
        let calls = calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|c| !c.contains("1357") && !c.contains("246810")),
            "a PIN was on the bus: {calls:?}"
        );
        let members: Vec<&str> = calls.iter().map(|c| c.split(' ').next().unwrap()).collect();
        assert_eq!(
            members,
            [
                "OpenPrompt",
                "Subscribe",
                "ChangePin",
                "ExpectPin",
                "ExpectPin",
                "ClosePrompt"
            ]
        );
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn setting_up_the_passkey_file_sends_both_secrets_only_over_the_pin_socket() {
    // As it was typed: nothing trims or normalises it.
    const PASSWORD: &str = " a pass phrase \u{e9} ";
    let daemon = Daemon::start();
    let dir = std::env::temp_dir().join(format!("lh-passkey-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("pin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        // The fake PIN socket: records each PIN, accepts it, and after the second one the fake
        // Agent reports the prompt's result.
        let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let got = Arc::clone(&received);
        let record = Arc::clone(&calls);
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut frame = Vec::new();
                stream.read_to_end(&mut frame).unwrap();
                got.lock().unwrap().push(frame[2..].to_vec());
                stream.write_all(&[0]).unwrap();
            }
            let id = record
                .lock()
                .unwrap()
                .iter()
                .find_map(|c| {
                    c.strip_prefix("OpenPrompt ")
                        .map(|r| r.split(' ').next().unwrap().to_string())
                })
                .unwrap();
            futures_lite::future::block_on(agent.emit_signal(
                None::<&str>,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                "Result",
                &(id.as_str(), "success", "", 0_u32),
            ))
            .unwrap();
            agent
        });
        let outcome = passkey_file_flow(
            &client,
            &socket,
            1000,
            Zeroizing::new(b"1357".to_vec()),
            Zeroizing::new(PASSWORD.as_bytes().to_vec()),
        )
        .await;
        let _agent = server.join().unwrap();
        assert_eq!(outcome, Ok(()));
        assert_eq!(
            *received.lock().unwrap(),
            [b"1357".to_vec(), PASSWORD.as_bytes().to_vec()]
        );
        let calls = calls.lock().unwrap();
        assert!(
            calls
                .iter()
                .all(|c| !c.contains("1357") && !c.contains(PASSWORD)),
            "a secret was on the bus: {calls:?}"
        );
        let members: Vec<&str> = calls.iter().map(|c| c.split(' ').next().unwrap()).collect();
        assert_eq!(
            members,
            [
                "OpenPrompt",
                "Subscribe",
                "SetPasskeyFile",
                "ExpectPin",
                "ExpectPin",
                "ClosePrompt"
            ]
        );
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_page_is_told_only_whether_there_is_a_passkey_file() {
    let home = std::env::temp_dir().join(format!("lh-passkey-home-{}", std::process::id()));
    let file = home.join(PASSKEY_FILE);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let told = || passkey_file_json(Some(home.as_os_str()));
    assert_eq!(told(), r#"{"exists":false}"#);
    std::fs::write(&file, "not even a database").unwrap();
    assert_eq!(told(), r#"{"exists":true}"#);
    let _ = std::fs::remove_dir_all(&home);
    for unknown in [None, Some("".as_ref()), Some("relative".as_ref())] {
        assert_eq!(passkey_file_json(unknown), "null");
    }
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn a_machine_without_howdy_hides_the_face_sheet_and_nothing_else() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup_with_face(&daemon, false, None).await;
        let snapshot = read_all(&client).await;
        assert_eq!(snapshot.face, "null");
        // No page error: the rest of the page works without Howdy.
        assert_eq!(snapshot.error, "");
        assert_eq!(snapshot.pin, r#"{"changedAt":1700000000,"set":true}"#);
    });
}

/// Emits the `Result` of the prompt the fake Agent was opened with, once `member` was called.
fn answer_when_called(
    agent: Connection,
    calls: Calls,
    member: &'static str,
    result: (&'static str, &'static str),
) -> std::thread::JoinHandle<Connection> {
    steps_then_answer(agent, calls, member, Vec::new(), result)
}

/// As [`answer_when_called`], with the `EnrolProgress` signals `steps` before the `Result`.
fn steps_then_answer(
    agent: Connection,
    calls: Calls,
    member: &'static str,
    steps: Vec<(&'static str, u32)>,
    result: (&'static str, &'static str),
) -> std::thread::JoinHandle<Connection> {
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let id = loop {
            let found = {
                let calls = calls.lock().unwrap();
                let called = calls.iter().any(|c| c.starts_with(member));
                let id = calls.iter().find_map(|c| {
                    c.strip_prefix("OpenPrompt ")
                        .map(|r| r.split(' ').next().unwrap().to_string())
                });
                id.filter(|_| called)
            };
            if let Some(id) = found {
                break id;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{member} was not called"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        for (step, done) in steps {
            futures_lite::future::block_on(agent.emit_signal(
                None::<&str>,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                "EnrolProgress",
                &(id.as_str(), step, done, 0_u32),
            ))
            .unwrap();
        }
        futures_lite::future::block_on(agent.emit_signal(
            None::<&str>,
            AGENT_OBJECT_PATH,
            AGENT_INTERFACE,
            "Result",
            &(id.as_str(), result.0, result.1, 0_u32),
        ))
        .unwrap();
        agent
    })
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn recording_a_face_sends_the_pin_only_over_the_pin_socket() {
    let daemon = Daemon::start();
    let dir = std::env::temp_dir().join(format!("lh-settings-face-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("pin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let got = Arc::clone(&received);
    let pins = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut frame = Vec::new();
        stream.read_to_end(&mut frame).unwrap();
        got.lock().unwrap().push(frame[2..].to_vec());
        stream.write_all(&[0]).unwrap();
    });
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        let answer = answer_when_called(
            agent,
            Arc::clone(&calls),
            "ExpectPin",
            ("failure", "no-face"),
        );
        let outcome =
            enrol_face_flow(&client, &socket, 1000, Zeroizing::new(b"246810".to_vec())).await;
        let _agent = answer.join().unwrap();
        pins.join().unwrap();
        assert_eq!(outcome, Err("failure: no-face".to_string()));
        assert_eq!(*received.lock().unwrap(), [b"246810".to_vec()]);
        let calls = calls.lock().unwrap();
        assert!(
            calls.iter().all(|c| !c.contains("246810")),
            "the PIN was on the bus: {calls:?}"
        );
        let members: Vec<&str> = calls.iter().map(|c| c.split(' ').next().unwrap()).collect();
        assert_eq!(
            members,
            [
                "OpenPrompt",
                "Subscribe",
                "EnrolFace",
                "ExpectPin",
                "ClosePrompt"
            ]
        );
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn testing_the_face_asks_for_no_pin() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        let answer = answer_when_called(agent, Arc::clone(&calls), "TestFace", ("success", ""));
        let outcome = test_face_flow(&client, Path::new("/nonexistent/pin.sock"), 1000).await;
        let _agent = answer.join().unwrap();
        assert_eq!(outcome, Ok(()));
        let members: Vec<String> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.split(' ').next().unwrap().to_string())
            .collect();
        assert_eq!(
            members,
            ["OpenPrompt", "Subscribe", "TestFace", "ClosePrompt"]
        );
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn deleting_the_face_calls_delete_face_for_the_caller_only() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, false).await;
        assert_eq!(delete_face(&client).await, Ok(()));
        assert_eq!(*calls.lock().unwrap(), ["DeleteFace"]);
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn each_touch_of_a_finger_recording_reaches_the_page() {
    let daemon = Daemon::start();
    let dir = std::env::temp_dir().join(format!("lh-settings-finger-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("pin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let got = Arc::clone(&received);
    let pins = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut frame = Vec::new();
        stream.read_to_end(&mut frame).unwrap();
        got.lock().unwrap().push(frame[2..].to_vec());
        stream.write_all(&[0]).unwrap();
    });
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        let answer = steps_then_answer(
            agent,
            Arc::clone(&calls),
            "ExpectPin",
            vec![("waiting", 0), ("passed", 1), ("lift", 1)],
            ("success", ""),
        );
        let mut steps = Vec::new();
        let outcome = enrol_finger_flow(
            &client,
            &socket,
            1000,
            "left-thumb",
            Zeroizing::new(b"246810".to_vec()),
            &mut |step, done, needed| steps.push(format!("{step} {done} {needed}")),
        )
        .await;
        let _agent = answer.join().unwrap();
        pins.join().unwrap();
        assert_eq!(outcome, Ok(()));
        assert_eq!(steps, ["waiting 0 0", "passed 1 0", "lift 1 0"]);
        assert_eq!(*received.lock().unwrap(), [b"246810".to_vec()]);
        let calls = calls.lock().unwrap();
        assert!(calls.iter().all(|c| !c.contains("246810")), "{calls:?}");
        let finger = calls
            .iter()
            .find(|c| c.starts_with("EnrolFingerprint "))
            .unwrap();
        assert!(finger.ends_with(" left-thumb"), "{finger}");
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn a_reset_sends_no_pin() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (agent, calls, client) = setup(&daemon, false).await;
        let answer = answer_when_called(agent, Arc::clone(&calls), "Reset", ("cancelled", ""));
        let outcome = reset_flow(&client, Path::new("/nonexistent/pin.sock"), 1000).await;
        let _agent = answer.join().unwrap();
        assert_eq!(outcome, Err("cancelled: ".to_string()));
        let members: Vec<String> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.split(' ').next().unwrap().to_string())
            .collect();
        assert_eq!(members, ["OpenPrompt", "Subscribe", "Reset", "ClosePrompt"]);
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn deleting_a_finger_names_only_the_finger() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, false).await;
        assert_eq!(delete_finger(&client, "right-thumb").await, Ok(()));
        assert_eq!(*calls.lock().unwrap(), ["DeleteFingerprint right-thumb"]);
    });
}

#[test]
fn an_error_of_another_kind_is_unavailable() {
    assert_eq!(error_name(&zbus::Error::InvalidReply), "Unavailable");
}
