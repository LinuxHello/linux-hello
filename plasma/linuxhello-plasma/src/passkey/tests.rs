//! Tests of the prompt window's calls against a fake Agent on a private bus and a fake PIN socket.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use linuxhello_dbus::{AGENT_BUS_NAME, AGENT_OBJECT_PATH};

use super::*;
use crate::testbus::Daemon;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.LinuxHello.Error")]
enum FakeError {
    #[zbus(error)]
    ZBus(zbus::Error),
    Denied(String),
}

/// Every call the fake Agent got, as "Member args".
type Calls = Arc<Mutex<Vec<String>>>;

/// An Agent with at most one waiting request, for `bank.example`.
struct FakeAgent {
    calls: Calls,
    waiting: Option<u64>,
    methods: &'static [&'static str],
    accounts: Vec<(u32, String, String, u64)>,
    notices: &'static [&'static str],
}

impl FakeAgent {
    /// Records `call`, and refuses it unless `request` waits.
    fn answer(&self, call: String, request: u64) -> Result<(), FakeError> {
        self.calls.lock().unwrap().push(call);
        if self.waiting == Some(request) {
            Ok(())
        } else {
            Err(FakeError::Denied("no".into()))
        }
    }
}

#[zbus::interface(name = "io.github.LinuxHello.Agent1")]
impl FakeAgent {
    async fn get_passkey_request(&self) -> Result<(u64, String), FakeError> {
        let request = self.waiting.unwrap_or_default();
        self.answer("GetPasskeyRequest".into(), request)?;
        Ok((request, "bank.example".into()))
    }
    async fn get_passkey_methods(&self, request: u64) -> Result<Vec<String>, FakeError> {
        self.answer(format!("GetPasskeyMethods {request}"), request)?;
        Ok(self.methods.iter().map(ToString::to_string).collect())
    }
    async fn get_passkey_accounts(
        &self,
        request: u64,
    ) -> Result<Vec<(u32, String, String, u64)>, FakeError> {
        self.answer(format!("GetPasskeyAccounts {request}"), request)?;
        Ok(self.accounts.clone())
    }
    async fn get_passkey_notices(&self, request: u64) -> Result<Vec<String>, FakeError> {
        self.answer(format!("GetPasskeyNotices {request}"), request)?;
        Ok(self.notices.iter().map(ToString::to_string).collect())
    }
    async fn choose_passkey_account(&self, request: u64, account: u32) -> Result<(), FakeError> {
        self.answer(format!("ChoosePasskeyAccount {request} {account}"), request)
    }
    async fn refuse_passkey_request(&self, request: u64) -> Result<(), FakeError> {
        self.answer(format!("RefusePasskeyRequest {request}"), request)
    }
    async fn expect_passkey_pin(&self, request: u64) -> Result<(), FakeError> {
        self.answer(format!("ExpectPasskeyPin {request}"), request)
    }
}

/// The fake Agent's connection, its record of calls, and a client connection.
async fn setup(daemon: &Daemon, waiting: Option<u64>) -> (Connection, Calls, Connection) {
    setup_with(daemon, waiting, &[]).await
}

/// As [`setup`], with the methods the Agent names.
async fn setup_with(
    daemon: &Daemon,
    waiting: Option<u64>,
    methods: &'static [&'static str],
) -> (Connection, Calls, Connection) {
    setup_all(daemon, waiting, methods, Vec::new(), &[]).await
}

/// As [`setup_with`], with the accounts the Agent lists and its notices.
async fn setup_all(
    daemon: &Daemon,
    waiting: Option<u64>,
    methods: &'static [&'static str],
    accounts: Vec<(u32, String, String, u64)>,
    notices: &'static [&'static str],
) -> (Connection, Calls, Connection) {
    let calls: Calls = Arc::default();
    let address = daemon.address.as_str();
    let agent = zbus::connection::Builder::address(address)
        .name(AGENT_BUS_NAME)
        .serve_at(
            AGENT_OBJECT_PATH,
            FakeAgent {
                calls: Arc::clone(&calls),
                waiting,
                methods,
                accounts,
                notices,
            },
        )
        .build()
        .await
        .unwrap();
    let client = zbus::connection::Builder::address(address)
        .build()
        .await
        .unwrap();
    (agent, calls, client)
}

/// A PIN socket in a directory of its own, removed when the value is dropped.
struct PinSocket {
    dir: PathBuf,
    path: PathBuf,
    listener: UnixListener,
}

impl PinSocket {
    fn bind(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("lh-passkey-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pin.sock");
        let listener = UnixListener::bind(&path).unwrap();
        Self {
            dir,
            path,
            listener,
        }
    }

    /// Takes one frame on a thread, answers it with `reply`, and returns it.
    fn take_one(&self, reply: u8) -> std::thread::JoinHandle<Vec<u8>> {
        let listener = self.listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut frame = Vec::new();
            stream.read_to_end(&mut frame).unwrap();
            stream.write_all(&[reply]).unwrap();
            frame
        })
    }
}

impl Drop for PinSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pin() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"246810".to_vec())
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn the_window_shows_the_website_the_agent_names() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, Some(7)).await;
        let shown = waiting(&client).await;
        assert_eq!(shown, Ok((7, "bank.example".to_string())));
        assert_eq!(*calls.lock().unwrap(), ["GetPasskeyRequest"]);
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn a_refusal_names_the_request_that_was_shown() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, Some(7)).await;
        assert_eq!(refuse_request(&client, 7).await, Ok(()));
        // A request that has ended: the one that waits now is not refused in its place.
        assert_eq!(refuse_request(&client, 6).await, Err("Denied".to_string()));
        assert_eq!(
            *calls.lock().unwrap(),
            ["RefusePasskeyRequest 7", "RefusePasskeyRequest 6"]
        );
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn the_pin_is_announced_for_the_shown_request_and_sent_only_over_the_pin_socket() {
    let daemon = Daemon::start();
    let socket = PinSocket::bind("sent");
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, Some(7)).await;
        let taken = socket.take_one(0);
        let sent = answer_with_pin(&client, &socket.path, 7, &pin()).await;
        assert_eq!(sent, Ok(()));
        assert_eq!(taken.join().unwrap(), b"\0\x06246810");
        assert_eq!(*calls.lock().unwrap(), ["ExpectPasskeyPin 7"]);
        // A PIN the socket refuses is not reported as sent.
        let taken = socket.take_one(1);
        let sent = answer_with_pin(&client, &socket.path, 7, &pin()).await;
        assert_eq!(sent, Err("Refused".to_string()));
        taken.join().unwrap();
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn no_pin_is_sent_when_the_agent_refuses_the_announcement() {
    let daemon = Daemon::start();
    let socket = PinSocket::bind("refused");
    socket.listener.set_nonblocking(true).unwrap();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup(&daemon, Some(7)).await;
        let sent = answer_with_pin(&client, &socket.path, 6, &pin()).await;
        assert_eq!(sent, Err("Denied".to_string()));
        assert!(socket.listener.accept().is_err(), "nobody connected");
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn without_a_waiting_request_nothing_is_shown_and_nothing_is_sent() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup(&daemon, None).await;
        assert_eq!(waiting(&client).await, Err("Denied".to_string()));
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn the_methods_are_the_ones_the_agent_names() {
    let daemon = Daemon::start();
    let cases: [(&'static [&'static str], (bool, bool)); 4] = [
        (&["fingerprint", "pin"], (true, true)),
        (&["pin"], (false, true)),
        (&["face", "something-new"], (false, false)),
        (&[], (false, false)),
    ];
    for (named, expected) in cases {
        futures_lite::future::block_on(async {
            let (_agent, calls, client) = setup_with(&daemon, Some(7), named).await;
            assert_eq!(methods(&client, 7).await, expected, "{named:?}");
            assert_eq!(*calls.lock().unwrap(), ["GetPasskeyMethods 7"]);
        });
    }
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn an_agent_that_refuses_the_question_offers_nothing() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup_with(&daemon, Some(7), &["fingerprint", "pin"]).await;
        assert_eq!(methods(&client, 6).await, (false, false));
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn the_accounts_are_the_ones_the_agent_lists_in_its_order() {
    let daemon = Daemon::start();
    let row = |number, name: &str| (number, name.to_string(), "Alice".to_string(), 9);
    futures_lite::future::block_on(async {
        let rows = vec![row(0, "alice@work"), row(1, "")];
        let (_agent, _calls, client) = setup_all(&daemon, Some(7), &[], rows, &[]).await;
        let listed: serde_json::Value =
            serde_json::from_str(&accounts(&client, 7).await.unwrap()).unwrap();
        let account =
            |name| serde_json::json!({"name": name, "displayName": "Alice", "createdAt": 9});
        assert_eq!(
            listed,
            serde_json::json!([account("alice@work"), account("")])
        );
        assert_eq!(accounts(&client, 6).await, Err("Denied".to_string()));
    });
    futures_lite::future::block_on(async {
        // The place in the list would name another account than the number does.
        let rows = vec![row(1, "alice@work"), row(0, "alice@home")];
        let (_agent, _calls, client) = setup_all(&daemon, Some(7), &[], rows, &[]).await;
        assert_eq!(accounts(&client, 7).await, Err("Unreadable".to_string()));
    });
    futures_lite::future::block_on(async {
        let (_agent, _calls, client) = setup(&daemon, Some(7)).await;
        assert_eq!(accounts(&client, 7).await, Ok(String::new()), "no choice");
    });
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn the_choice_names_the_request_that_was_shown() {
    let daemon = Daemon::start();
    futures_lite::future::block_on(async {
        let (_agent, calls, client) = setup(&daemon, Some(7)).await;
        assert_eq!(choose_account(&client, 7, 1).await, Ok(()));
        let ended = choose_account(&client, 6, 0).await;
        assert_eq!(ended, Err("Denied".to_string()));
        assert_eq!(
            *calls.lock().unwrap(),
            ["ChoosePasskeyAccount 7 1", "ChoosePasskeyAccount 6 0"]
        );
    });
}

#[test]
fn an_account_name_cannot_hide_or_turn_text() {
    assert_eq!(visible("alice\u{202e}krow@"), "alicekrow@");
    assert_eq!(visible("al\u{200b}ice\n\u{2066}\u{feff}\u{7}"), "alice");
    assert_eq!(visible("Zoë Łukasz 山田 🙂"), "Zoë Łukasz 山田 🙂");
}

#[test]
#[ignore = "needs dbus-daemon; run with `cargo test -- --ignored`"]
fn without_the_notices_the_window_asks_as_usual() {
    let daemon = Daemon::start();
    let cases: [(&'static [&'static str], u64, bool); 4] = [
        (&["something-new", "second-passkey"], 7, true),
        (&["something-new"], 7, false),
        (&[], 7, false),
        // Refused: that request does not wait.
        (&["second-passkey"], 6, false),
    ];
    for (codes, request, expected) in cases {
        futures_lite::future::block_on(async {
            let (_agent, _calls, client) =
                setup_all(&daemon, Some(7), &[], Vec::new(), codes).await;
            let reminds = reminds_of_a_second_passkey(&client, request).await;
            assert_eq!(reminds, expected, "{codes:?}");
        });
    }
}
