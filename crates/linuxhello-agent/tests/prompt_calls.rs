//! The calls the prompt window makes for a waiting passkey request, `GetPasskeyRequest`,
//! `GetPasskeyAccounts`, `ChoosePasskeyAccount`, `GetPasskeyNotices`, `GetPasskeyMethods`, `RefusePasskeyRequest` and `ExpectPasskeyPin`, and the adapter that starts and stops the window
//! (ADR-0034; P-75, #639, #642).
//! The bus is a real private `dbus-daemon`. A test cannot run under the window's AppArmor profile, so
//! most tests put their own check of the caller in; one uses the real one, which must refuse them.
//! Needs the `dbus-daemon` binary.

mod common;

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::{call, connect, is_error, my_uid, run, Daemon};
use linuxhello_agent::audit::{Audit, AuditSink, Event};
use linuxhello_agent::bus::ctap::Cancel;
use linuxhello_agent::bus::systemd::{window_check, SystemdWindow};
use linuxhello_agent::bus::{serve_with_extras, Extras, PromptWindow, WindowCheck};
use linuxhello_agent::methods::pin::{PinVerifier, VerifyError};
use linuxhello_agent::orchestrator::{Cancel as Stop, Method, MethodEnd};
use linuxhello_agent::passkey::window::{
    pin_target, Desk, PinCheck, SensorCheck, WindowPresence, WindowUnit,
};
use linuxhello_agent::passkey::{Account, Gesture, NoGesture, Presence};
use linuxhello_agent::pinlock::service::{Limits, PinLockService};
use linuxhello_agent::pinlock::store::PinLockFile;
use linuxhello_agent::pinsocket::{PinSocket, PinTarget, REPLY_ACCEPTED, REPLY_REFUSED};
use linuxhello_agent::promptpeer::PromptPeer;
use linuxhello_agent::state::Config;
use linuxhello_dbus::{AuthMethod, PromptReason};
use zbus::connection::Builder;
use zbus::{fdo, Connection, OwnedObjectPath};

const DENIED: &str = "io.github.LinuxHello.Error.Denied";

/// A window that starts and stops without a word.
struct NoUnit;

impl WindowUnit for NoUnit {
    fn start(&self, _uid: u32) -> bool {
        true
    }
    fn stop(&self, _uid: u32) {}
}

/// Counts what the Agent audits.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<usize>>);

impl AuditSink for Recorder {
    fn record(&self, _event: &Event) {
        *self.0.lock().unwrap() += 1;
    }
}

/// A check that answers `peer` for the connection named `own` and refuses every other one.
fn check(own: &Connection, peer: PromptPeer) -> WindowCheck {
    let own = own.unique_name().expect("a unique name").to_string();
    Arc::new(move |_, caller, _| {
        let peer = if caller.as_str() == own {
            peer
        } else {
            PromptPeer::Refused
        };
        Box::pin(async move { peer })
    })
}

/// An Agent with this window check, and its audit trail.
async fn agent(daemon: &Daemon, window: Option<PromptWindow>) -> (Connection, Recorder) {
    agent_with(daemon, window, None).await
}

/// The same Agent with a PIN socket.
async fn agent_with(
    daemon: &Daemon,
    window: Option<PromptWindow>,
    pin_socket: Option<Arc<PinSocket>>,
) -> (Connection, Recorder) {
    let recorder = Recorder::default();
    let extras = Extras {
        audit: Some(Audit::new(Box::new(recorder.clone()))),
        prompt_window: window,
        pin_socket,
        ..Extras::default()
    };
    let builder = Builder::address(daemon.address.as_str());
    let connection = serve_with_extras(builder, Config::new(vec![]), None, extras)
        .await
        .expect("the Agent");
    (connection, recorder)
}

type Asked = JoinHandle<Result<Gesture, NoGesture>>;

/// Lets a request of `uid` for `rp_id` wait, and returns its number.
fn wait_for(desk: &Arc<Desk>, uid: u32, rp_id: &'static str, cancel: &Cancel) -> (u64, Asked) {
    let presence = WindowPresence::new(Arc::clone(desk), Arc::new(NoUnit), Arc::new(|_| true));
    wait_with(presence, desk, uid, rp_id, cancel)
}

/// The same with a presence check of the test's own.
fn wait_with(
    presence: WindowPresence,
    desk: &Arc<Desk>,
    uid: u32,
    rp_id: &'static str,
    cancel: &Cancel,
) -> (u64, Asked) {
    let cancel = cancel.clone();
    let asked = std::thread::spawn(move || presence.ask(uid, rp_id, &cancel));
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(waiting) = desk.waiting(uid) {
            return (waiting.request, asked);
        }
        assert!(Instant::now() < until, "the request never waited");
        std::thread::yield_now();
    }
}

/// What `GetPasskeyRequest` tells `client`.
async fn shown(client: &Connection) -> zbus::Result<(u64, String)> {
    call(client, "GetPasskeyRequest", &())
        .await?
        .body()
        .deserialize()
}

#[test]
fn only_the_agents_own_window_reads_the_waiting_request() {
    for peer in [PromptPeer::Pinned, PromptPeer::Unpinned] {
        let daemon = Daemon::start();
        run(async {
            let window = connect(&daemon).await;
            let other = connect(&daemon).await;
            let desk = Arc::new(Desk::default());
            let (_agent, audited) = agent(
                &daemon,
                Some(PromptWindow {
                    desk: Arc::clone(&desk),
                    check: check(&window, peer),
                }),
            )
            .await;
            // Nothing waits: the window and the other program get the same refusal.
            for client in [&window, &other] {
                assert!(is_error(
                    &call(client, "GetPasskeyRequest", &()).await,
                    DENIED
                ));
            }
            let cancel = Cancel::default();
            let (request, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
            assert_eq!(
                shown(&window).await.expect("the request"),
                (request, "example.org".to_string())
            );
            assert!(is_error(
                &call(&other, "GetPasskeyRequest", &()).await,
                DENIED
            ));
            assert_eq!(*audited.0.lock().unwrap(), 3, "each refusal is audited");
            cancel.fire();
            assert!(asked.join().unwrap().is_err());
        });
    }
}

#[test]
fn only_the_agents_own_window_refuses_a_request() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let other = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let (_agent, _) = agent(
            &daemon,
            Some(PromptWindow {
                desk: Arc::clone(&desk),
                check: check(&window, PromptPeer::Unpinned),
            }),
        )
        .await;
        let (request, asked) = wait_for(&desk, my_uid(), "example.org", &Cancel::default());
        assert!(is_error(
            &call(&other, "RefusePasskeyRequest", &(request,)).await,
            DENIED
        ));
        assert!(desk.waiting(my_uid()).is_some(), "the request still waits");
        call(&window, "RefusePasskeyRequest", &(request,))
            .await
            .expect("refused");
        assert!(matches!(asked.join().unwrap(), Err(NoGesture::Refused)));
    });
}

#[test]
fn a_window_is_told_only_its_own_users_request() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let (_agent, _) = agent(
            &daemon,
            Some(PromptWindow {
                desk: Arc::clone(&desk),
                check: check(&window, PromptPeer::Pinned),
            }),
        )
        .await;
        let cancel = Cancel::default();
        let (request, asked) = wait_for(&desk, my_uid() + 1, "other.example", &cancel);
        assert!(is_error(
            &call(&window, "GetPasskeyRequest", &()).await,
            DENIED
        ));
        assert!(is_error(
            &call(&window, "RefusePasskeyRequest", &(request,)).await,
            DENIED
        ));
        assert!(desk.waiting(my_uid() + 1).is_some());
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn a_refusal_for_an_ended_request_is_denied() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let (_agent, _) = agent(
            &daemon,
            Some(PromptWindow {
                desk: Arc::clone(&desk),
                check: check(&window, PromptPeer::Pinned),
            }),
        )
        .await;
        let ended = Cancel::default();
        let (old, asked) = wait_for(&desk, my_uid(), "example.org", &ended);
        ended.fire();
        assert!(asked.join().unwrap().is_err());
        let cancel = Cancel::default();
        let (new, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&window, "RefusePasskeyRequest", &(old,)).await,
            DENIED
        ));
        assert_eq!(desk.waiting(my_uid()).expect("still waits").request, new);
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn an_agent_without_a_window_check_denies_every_call() {
    let daemon = Daemon::start();
    run(async {
        let client = connect(&daemon).await;
        let (_agent, _) = agent(&daemon, None).await;
        assert!(is_error(
            &call(&client, "GetPasskeyRequest", &()).await,
            DENIED
        ));
        assert!(is_error(
            &call(&client, "RefusePasskeyRequest", &(0_u64,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&client, "ExpectPasskeyPin", &(0_u64,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&client, "GetPasskeyMethods", &(0_u64,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&client, "GetPasskeyAccounts", &(0_u64,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&client, "ChoosePasskeyAccount", &(0_u64, 0_u32)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&client, "GetPasskeyNotices", &(0_u64,)).await,
            DENIED
        ));
    });
}

/// A PIN socket served in a private directory, and what it hands on.
struct Pins {
    socket: Arc<PinSocket>,
    path: std::path::PathBuf,
    got: Receiver<(u32, PinTarget, Vec<u8>)>,
    _dir: tempfile::TempDir,
}

fn pins() -> Pins {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("pin.sock");
    let socket = Arc::new(PinSocket::bind(&path, my_uid()).unwrap());
    let (sent, got) = channel();
    PinSocket::serve_forever(Arc::clone(&socket), move |s| {
        let _ = sent.send((s.subject, s.target, s.pin.to_vec()));
    });
    Pins {
        socket,
        path,
        got,
        _dir: dir,
    }
}

impl Pins {
    /// The reply byte to one frame that carries `pin`.
    fn send(&self, pin: &[u8]) -> u8 {
        let mut stream = UnixStream::connect(&self.path).expect("connect");
        let mut frame = u16::try_from(pin.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(pin);
        // A refused client may be cut off before it has sent everything.
        drop(stream.write_all(&frame));
        drop(stream.shutdown(Shutdown::Write));
        let mut reply = [9_u8; 1];
        stream.read_exact(&mut reply).expect("one byte of reply");
        reply[0]
    }
}

#[test]
fn a_pin_from_the_window_reaches_its_request() {
    // A window that is not pinned may pass a PIN on too: the TPM checks the PIN (ADR-0034).
    for peer in [PromptPeer::Pinned, PromptPeer::Unpinned] {
        let (daemon, pins) = (Daemon::start(), pins());
        run(async {
            let window = connect(&daemon).await;
            let desk = Arc::new(Desk::default());
            let prompt_window = PromptWindow {
                desk: Arc::clone(&desk),
                check: check(&window, peer),
            };
            let socket = Some(Arc::clone(&pins.socket));
            let (_agent, _) = agent_with(&daemon, Some(prompt_window), socket).await;
            let cancel = Cancel::default();
            let (request, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
            assert_eq!(pins.send(b"1234"), REPLY_REFUSED, "not announced yet");
            call(&window, "ExpectPasskeyPin", &(request,))
                .await
                .expect("announced");
            assert_eq!(pins.send(b"1234"), REPLY_ACCEPTED);
            let (subject, target, pin) = pins
                .got
                .recv_timeout(Duration::from_secs(5))
                .expect("the PIN");
            assert_eq!((subject, &*pin), (my_uid(), &b"1234"[..]));
            assert!(target == pin_target(my_uid(), request), "for this request");
            assert_eq!(pins.send(b"1234"), REPLY_REFUSED, "one PIN per call");
            cancel.fire();
            assert!(asked.join().unwrap().is_err());
        });
    }
}

#[test]
fn only_the_agents_own_window_announces_a_pin() {
    let (daemon, pins) = (Daemon::start(), pins());
    run(async {
        let window = connect(&daemon).await;
        let other = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Pinned),
        };
        let socket = Some(Arc::clone(&pins.socket));
        let (_agent, audited) = agent_with(&daemon, Some(prompt_window), socket).await;
        let cancel = Cancel::default();
        let (request, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&other, "ExpectPasskeyPin", &(request,)).await,
            DENIED
        ));
        assert_eq!(*audited.0.lock().unwrap(), 1, "the refusal is audited");
        // Both connections are this process, so an announcement would have let this PIN in.
        assert_eq!(pins.send(b"1234"), REPLY_REFUSED);
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn a_pin_announced_for_an_ended_request_is_denied() {
    let (daemon, pins) = (Daemon::start(), pins());
    run(async {
        let window = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Pinned),
        };
        let socket = Some(Arc::clone(&pins.socket));
        let (_agent, _) = agent_with(&daemon, Some(prompt_window), socket).await;
        let ended = Cancel::default();
        let (old, asked) = wait_for(&desk, my_uid(), "example.org", &ended);
        ended.fire();
        assert!(asked.join().unwrap().is_err());
        // With nothing waiting, and with the next request waiting.
        assert!(is_error(
            &call(&window, "ExpectPasskeyPin", &(old,)).await,
            DENIED
        ));
        let cancel = Cancel::default();
        let (_, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&window, "ExpectPasskeyPin", &(old,)).await,
            DENIED
        ));
        assert_eq!(pins.send(b"1234"), REPLY_REFUSED);
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn a_pin_for_a_passkey_without_a_socket_is_unavailable() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Pinned),
        };
        let (_agent, _) = agent(&daemon, Some(prompt_window)).await;
        let cancel = Cancel::default();
        let (request, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&window, "ExpectPasskeyPin", &(request,)).await,
            "io.github.LinuxHello.Error.Unavailable"
        ));
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn the_real_check_refuses_a_program_outside_the_prompts_profile() {
    let daemon = Daemon::start();
    run(async {
        let client = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let (_agent, _) = agent(
            &daemon,
            Some(PromptWindow {
                desk: Arc::clone(&desk),
                check: window_check(),
            }),
        )
        .await;
        let cancel = Cancel::default();
        let (_, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&client, "GetPasskeyRequest", &()).await,
            DENIED
        ));
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

/// A reader whose scans end when the test says so.
struct Touches(Arc<Mutex<Receiver<MethodEnd>>>);

impl Method for Touches {
    fn kind(&self) -> AuthMethod {
        AuthMethod::Fingerprint
    }

    fn available(&self) -> bool {
        true
    }

    fn run(&mut self, cancel: &Stop) -> MethodEnd {
        while !cancel.is_cancelled() {
            let touch = self.0.lock().unwrap().try_recv();
            if let Ok(end) = touch {
                return end;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        MethodEnd::Cancelled
    }
}

/// No PIN is typed in these tests.
struct NoPin;

impl PinVerifier for NoPin {
    fn available(&self, _uid: u32) -> bool {
        true
    }

    fn verify(&self, _uid: u32, _pin: &[u8]) -> Result<bool, VerifyError> {
        Err(VerifyError)
    }
}

/// Takes PINs, and can check none.
fn pin_check(dir: &tempfile::TempDir) -> PinCheck {
    PinCheck {
        inbox: Arc::default(),
        lock: Arc::new(PinLockService::start(
            PinLockFile::new(dir.path().join("pinlock.toml"), my_uid()),
            Limits {
                max_attempts: 5,
                lockout_secs: 600,
                max_lockout_secs: 86_400,
            },
        )),
        verifier: Arc::new(NoPin),
        clock: || 1_000,
    }
}

/// What `GetPasskeyMethods` tells `client` about `request`.
async fn methods(client: &Connection, request: u64) -> zbus::Result<Vec<String>> {
    call(client, "GetPasskeyMethods", &(request,))
        .await?
        .body()
        .deserialize()
}

/// Asks until the answer is `expected`.
async fn methods_become(client: &Connection, request: u64, expected: &[&str]) {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let now = methods(client, request).await.expect("the methods");
        if now == expected {
            return;
        }
        assert!(Instant::now() < until, "still {now:?}, not {expected:?}");
        async_io::Timer::after(Duration::from_millis(1)).await;
    }
}

#[test]
fn the_window_learns_whether_the_reader_runs() {
    let daemon = Daemon::start();
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let window = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Unpinned),
        };
        let (_agent, _) = agent(&daemon, Some(prompt_window)).await;
        let (touch, touches) = channel();
        let touches = Arc::new(Mutex::new(touches));
        // The TPM's answer, which the test holds back at first.
        let (tpm_says, tpm_answer) = channel();
        let tpm_answer = Mutex::new(tpm_answer);
        let sensor = SensorCheck::new(
            Arc::new(|_| true),
            Arc::new(move |_| tpm_answer.lock().unwrap().recv().unwrap_or(false)),
            Arc::new(move |_| Some(Box::new(Touches(Arc::clone(&touches))) as Box<dyn Method>)),
        );
        let pin = pin_check(&dir);
        let presence = WindowPresence::new(Arc::clone(&desk), Arc::new(NoUnit), Arc::new(|_| true))
            .with_pin(pin)
            .with_sensor(sensor);
        let cancel = Cancel::default();
        let (request, asked) = wait_with(presence, &desk, my_uid(), "example.org", &cancel);
        assert_eq!(
            methods(&window, request).await.expect("the methods"),
            ["pin"],
            "the TPM has not answered yet"
        );
        tpm_says.send(true).unwrap();
        methods_become(&window, request, &["fingerprint", "pin"]).await;
        for _ in 0..3 {
            touch
                .send(MethodEnd::Failure(PromptReason::NotRecognised))
                .unwrap();
        }
        methods_become(&window, request, &["pin"]).await;
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn only_the_agents_own_window_learns_the_account_names() {
    let (daemon, pins) = (Daemon::start(), pins());
    let dir = tempfile::tempdir().unwrap();
    run(async {
        let window = connect(&daemon).await;
        let other = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Unpinned),
        };
        let socket = Some(Arc::clone(&pins.socket));
        let (_agent, audited) = agent_with(&daemon, Some(prompt_window), socket).await;
        let presence = WindowPresence::new(Arc::clone(&desk), Arc::new(NoUnit), Arc::new(|_| true))
            .with_pin(pin_check(&dir));
        let accounts = ["alice@work", ""].map(|name| Account {
            name: name.into(),
            display_name: "Alice".into(),
            created_at: 1_766_000_000,
        });
        let cancel = Cancel::default();
        let token = cancel.clone();
        let asked = std::thread::spawn(move || {
            presence.ask_which(my_uid(), "example.org", &accounts, &token)
        });
        let until = Instant::now() + Duration::from_secs(10);
        let request = loop {
            if let Some(waiting) = desk.waiting(my_uid()) {
                break waiting.request;
            }
            assert!(Instant::now() < until, "the request never waited");
            std::thread::yield_now();
        };
        // Another program learns no name and makes no choice.
        assert!(is_error(
            &call(&other, "GetPasskeyAccounts", &(request,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&other, "ChoosePasskeyAccount", &(request, 0_u32)).await,
            DENIED
        ));
        assert_eq!(*audited.0.lock().unwrap(), 2, "each refusal is audited");
        // Nor does the window for another request.
        assert!(is_error(
            &call(&window, "GetPasskeyAccounts", &(request + 1,)).await,
            DENIED
        ));
        let listed: Vec<(u32, String, String, u64)> =
            call(&window, "GetPasskeyAccounts", &(request,))
                .await
                .expect("the accounts")
                .body()
                .deserialize()
                .unwrap();
        let row = |number, name: &str| (number, name.into(), "Alice".into(), 1_766_000_000);
        assert_eq!(listed, [row(0, "alice@work"), row(1, "")]);
        // Before the choice no method is offered and no PIN can be announced.
        let none: [&str; 0] = [];
        assert_eq!(methods(&window, request).await.expect("the methods"), none);
        assert!(is_error(
            &call(&window, "ExpectPasskeyPin", &(request,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(&window, "ChoosePasskeyAccount", &(request, 2_u32)).await,
            "io.github.LinuxHello.Error.InvalidArgument"
        ));
        call(&window, "ChoosePasskeyAccount", &(request, 1_u32))
            .await
            .expect("chosen");
        assert_eq!(
            methods(&window, request).await.expect("the methods"),
            ["pin"]
        );
        call(&window, "ExpectPasskeyPin", &(request,))
            .await
            .expect("announced");
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn only_the_agents_own_window_learns_the_notices() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let other = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Unpinned),
        };
        let (_agent, audited) = agent(&daemon, Some(prompt_window)).await;
        for notices in [&["second-passkey"][..], &[]] {
            let presence =
                WindowPresence::new(Arc::clone(&desk), Arc::new(NoUnit), Arc::new(|_| true));
            let cancel = Cancel::default();
            let token = cancel.clone();
            let asked = std::thread::spawn(move || {
                presence.ask_noting(my_uid(), "example.org", notices, &token)
            });
            let until = Instant::now() + Duration::from_secs(10);
            let request = loop {
                if let Some(waiting) = desk.waiting(my_uid()) {
                    break waiting.request;
                }
                assert!(Instant::now() < until, "the request never waited");
                std::thread::yield_now();
            };
            let told: Vec<String> = call(&window, "GetPasskeyNotices", &(request,))
                .await
                .expect("the notices")
                .body()
                .deserialize()
                .unwrap();
            assert_eq!(told, notices);
            let refused = *audited.0.lock().unwrap();
            for (client, number) in [(&other, request), (&window, request + 1)] {
                let answer = call(client, "GetPasskeyNotices", &(number,)).await;
                assert!(is_error(&answer, DENIED));
            }
            assert_eq!(*audited.0.lock().unwrap(), refused + 2, "both are audited");
            cancel.fire();
            assert!(asked.join().unwrap().is_err());
        }
    });
}

#[test]
fn only_the_agents_own_window_learns_the_methods() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let other = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Pinned),
        };
        let (_agent, audited) = agent(&daemon, Some(prompt_window)).await;
        let cancel = Cancel::default();
        let (request, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&other, "GetPasskeyMethods", &(request,)).await,
            DENIED
        ));
        assert_eq!(*audited.0.lock().unwrap(), 1, "the refusal is audited");
        // This request takes neither a PIN nor a match.
        let none: [&str; 0] = [];
        assert_eq!(methods(&window, request).await.expect("the methods"), none);
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

#[test]
fn the_methods_of_an_ended_request_are_denied() {
    let daemon = Daemon::start();
    run(async {
        let window = connect(&daemon).await;
        let desk = Arc::new(Desk::default());
        let prompt_window = PromptWindow {
            desk: Arc::clone(&desk),
            check: check(&window, PromptPeer::Pinned),
        };
        let (_agent, _) = agent(&daemon, Some(prompt_window)).await;
        let ended = Cancel::default();
        let (old, asked) = wait_for(&desk, my_uid(), "example.org", &ended);
        ended.fire();
        assert!(asked.join().unwrap().is_err());
        let cancel = Cancel::default();
        let (_, asked) = wait_for(&desk, my_uid(), "example.org", &cancel);
        assert!(is_error(
            &call(&window, "GetPasskeyMethods", &(old,)).await,
            DENIED
        ));
        cancel.fire();
        assert!(asked.join().unwrap().is_err());
    });
}

/// A systemd that records the jobs, and refuses them when told to.
struct Manager {
    jobs: Arc<Mutex<Vec<String>>>,
    refuse: Arc<AtomicBool>,
}

impl Manager {
    fn job(&self, member: &str, unit: &str) -> fdo::Result<OwnedObjectPath> {
        self.jobs.lock().unwrap().push(format!("{member} {unit}"));
        if self.refuse.load(Ordering::SeqCst) {
            return Err(fdo::Error::AccessDenied("no".into()));
        }
        Ok(OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").expect("a path"))
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    async fn start_unit(&self, name: String, _mode: String) -> fdo::Result<OwnedObjectPath> {
        self.job("start", &name)
    }

    async fn stop_unit(&self, name: String, _mode: String) -> fdo::Result<OwnedObjectPath> {
        self.job("stop", &name)
    }
}

#[test]
fn the_adapter_starts_and_stops_the_unit_and_reports_a_refusal() {
    let daemon = Daemon::start();
    let (jobs, refuse) = (Arc::default(), Arc::new(AtomicBool::new(false)));
    let manager = Manager {
        jobs: Arc::clone(&jobs),
        refuse: Arc::clone(&refuse),
    };
    let (_systemd, connection) = run(async {
        let systemd = Builder::address(daemon.address.as_str())
            .serve_at("/org/freedesktop/systemd1", manager)
            .name("org.freedesktop.systemd1")
            .build()
            .await
            .expect("the fake systemd");
        (systemd, connect(&daemon).await)
    });
    let window = SystemdWindow::new(connection);
    assert!(window.start(1000));
    window.stop(1000);
    refuse.store(true, Ordering::SeqCst);
    assert!(!window.start(1000));
    window.stop(1000);
    assert!(!window.start(999), "not a person's uid");
    let unit = "linuxhello-prompt@1000.service";
    assert_eq!(
        *jobs.lock().unwrap(),
        [
            format!("start {unit}"),
            format!("stop {unit}"),
            format!("start {unit}"),
            format!("stop {unit}")
        ]
    );
}

#[test]
fn a_systemd_that_refuses_the_window_refuses_the_request() {
    let daemon = Daemon::start();
    let ask = |connection: Connection| {
        let desk = Arc::new(Desk::default());
        let window = Arc::new(SystemdWindow::new(connection));
        let presence = WindowPresence::new(Arc::clone(&desk), window, Arc::new(|_| true));
        let answer = presence.ask(1000, "example.org", &Cancel::default());
        assert!(matches!(answer, Err(NoGesture::Refused)));
        assert!(desk.waiting(1000).is_none(), "nothing waits afterwards");
    };
    // No systemd answers on this bus at all.
    ask(run(connect(&daemon)));
    // systemd refuses, as without the unit or without polkit's permission.
    let jobs = Arc::default();
    let manager = Manager {
        jobs: Arc::clone(&jobs),
        refuse: Arc::new(AtomicBool::new(true)),
    };
    let _systemd = run(async {
        Builder::address(daemon.address.as_str())
            .serve_at("/org/freedesktop/systemd1", manager)
            .name("org.freedesktop.systemd1")
            .build()
            .await
            .expect("the fake systemd")
    });
    ask(run(connect(&daemon)));
    let asked = jobs.lock().unwrap();
    assert_eq!(asked[0], "start linuxhello-prompt@1000.service");
}
