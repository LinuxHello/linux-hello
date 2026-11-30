//! Tests of the settings page's calls against a fake Agent on a private bus and a fake PIN socket.

use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use super::*;

/// A private bus daemon that is stopped when the value is dropped.
struct Daemon {
    child: Child,
    address: String,
}

impl Daemon {
    fn start() -> Self {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon must be installed to run this test");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Self {
            child,
            address: line.trim().to_string(),
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The errors the fake Agent answers with, named as the Agent's are.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.LinuxHello.Error")]
enum FakeError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Denied(String),
}

/// Every call the fake Agent got, as "Member args".
type Calls = Arc<Mutex<Vec<String>>>;

/// An Agent that answers the settings calls with fixed values and records every call.
struct FakeAgent {
    calls: Calls,
    deny_pin_state: bool,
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
    async fn set_user_policy(&self, text: &str) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("SetUserPolicy {text}"));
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
    async fn expect_pin(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("ExpectPin {id}"));
    }
    async fn close_prompt(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("ClosePrompt {id}"));
    }
}

/// The daemon, the fake Agent's connection, its record of calls, and a client connection.
async fn setup(daemon: &Daemon, deny_pin_state: bool) -> (Connection, Calls, Connection) {
    let calls: Calls = Arc::default();
    let agent = zbus::connection::Builder::address(daemon.address.as_str())
        .name(AGENT_BUS_NAME)
        .serve_at(
            AGENT_OBJECT_PATH,
            FakeAgent {
                calls: Arc::clone(&calls),
                deny_pin_state,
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
        // No call names a user: the Agent answers each for the caller alone (ADR-0027).
        let calls = calls.lock().unwrap();
        assert_eq!(
            *calls,
            [
                "GetStatus",
                "GetPinState",
                "GetPinRules",
                "GetEffectivePolicy",
                "GetUserPolicy"
            ]
        );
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
fn set_user_policy_sends_the_toml_unchanged() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, false).await;
        let text = "[context.sudo]\nmethods = [\"pin\"] # ünïcode\n";
        assert_eq!(write_policy(&client, text).await, Ok(()));
        assert_eq!(*calls.lock().unwrap(), [format!("SetUserPolicy {text}")]);
    });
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
fn an_error_of_another_kind_is_unavailable() {
    assert_eq!(error_name(&zbus::Error::InvalidReply), "Unavailable");
}
