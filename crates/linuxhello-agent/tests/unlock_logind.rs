//! The unlock state manager's view of logind (#502): logind's signals become the events that end a
//! user's unlock window, a signal from anyone but logind is ignored, the Agent holds a delay
//! inhibitor for sleep and takes a new one after a resume, and the list of who is logged in comes
//! from logind. The bus is a real private `dbus-daemon` and logind is a fake on it. Needs the
//! `dbus-daemon` binary (package `dbus-daemon`).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use common::{connect, run, Daemon};
use linuxhello_agent::bus::logind::{watch, LogindSessions};
use linuxhello_agent::unlock::{Sessions, UnlockEvent};
use zbus::connection::Builder;
use zbus::{Connection, OwnedFd, OwnedObjectPath, OwnedVariant};

/// The path of the fake session of user 1000.
const SESSION_PATH: &str = "/org/freedesktop/login1/session/_1";

/// The fake `org.freedesktop.login1.Manager`.
struct Manager {
    /// How often a delay inhibitor was asked for.
    inhibits: Arc<AtomicU32>,
}

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    /// A delay inhibitor: here a descriptor of `/dev/null`.
    async fn inhibit(&self, what: &str, _who: &str, _why: &str, mode: &str) -> OwnedFd {
        assert_eq!((what, mode), ("sleep", "delay"));
        self.inhibits.fetch_add(1, Ordering::SeqCst);
        let file = std::fs::File::open("/dev/null").unwrap();
        OwnedFd::from(std::os::fd::OwnedFd::from(file))
    }

    /// Three sessions: two of user 1000, one of user 1001.
    async fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
        let path = OwnedObjectPath::try_from(SESSION_PATH).unwrap();
        vec![
            (
                "1".into(),
                1000,
                "anna".into(),
                "seat0".into(),
                path.clone(),
            ),
            ("2".into(), 1000, "anna".into(), "".into(), path.clone()),
            ("3".into(), 1001, "ben".into(), "".into(), path),
        ]
    }
}

/// The fake session of user 1000.
struct Session;

#[zbus::interface(name = "org.freedesktop.login1.Session")]
impl Session {
    /// The session's user: its uid and its object path.
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (
            1000,
            OwnedObjectPath::try_from("/org/freedesktop/login1/user/_1000").unwrap(),
        )
    }
}

/// The fake logind on `daemon`, and its count of inhibitors.
async fn logind(daemon: &Daemon) -> (Connection, Arc<AtomicU32>) {
    let inhibits = Arc::new(AtomicU32::new(0));
    let connection = Builder::address(daemon.address.as_str())
        .name("org.freedesktop.login1")
        .serve_at(
            "/org/freedesktop/login1",
            Manager {
                inhibits: Arc::clone(&inhibits),
            },
        )
        .serve_at(SESSION_PATH, Session)
        .build()
        .await
        .expect("serve the fake logind");
    (connection, inhibits)
}

/// Emits `member` of `interface` at `path` from `connection`.
async fn emit<B: serde::Serialize + zbus::zvariant::DynamicType>(
    connection: &Connection,
    path: &str,
    interface: &str,
    member: &str,
    body: &B,
) {
    connection
        .emit_signal(None::<&str>, path, interface, member, body)
        .await
        .expect("emit");
}

/// A `PropertiesChanged` of a session's `LockedHint`.
fn locked_hint(value: bool) -> (&'static str, HashMap<String, OwnedVariant>, Vec<String>) {
    let mut changed = HashMap::new();
    changed.insert("LockedHint".to_string(), OwnedVariant::from(value));
    ("org.freedesktop.login1.Session", changed, Vec::new())
}

/// Waits up to two seconds for `condition`.
fn eventually(condition: impl Fn() -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn logind_signals_become_unlock_events() {
    let daemon = Daemon::start();
    let (logind, inhibits) = run(logind(&daemon));
    let (sender, events) = mpsc::channel();
    let address = daemon.address.clone();
    std::thread::spawn(move || {
        let _ = run(watch(Some(&address), move |event| {
            let _ = sender.send(event);
        }));
    });
    // The watcher has its match before it asks for the inhibitor, so it hears what follows.
    assert!(eventually(|| inhibits.load(Ordering::SeqCst) == 1));
    let next = || events.recv_timeout(Duration::from_secs(2)).ok();
    let manager = "org.freedesktop.login1.Manager";
    let session = "org.freedesktop.login1.Session";
    let properties = "org.freedesktop.DBus.Properties";
    run(async {
        // A lock: the user is read from logind.
        emit(&logind, SESSION_PATH, session, "Lock", &()).await;
        assert_eq!(next(), Some(UnlockEvent::Locked { uid: Some(1000) }));
        // `LockedHint` turning true is a lock; turning false is nothing.
        emit(
            &logind,
            SESSION_PATH,
            properties,
            "PropertiesChanged",
            &locked_hint(false),
        )
        .await;
        emit(
            &logind,
            SESSION_PATH,
            properties,
            "PropertiesChanged",
            &locked_hint(true),
        )
        .await;
        assert_eq!(next(), Some(UnlockEvent::Locked { uid: Some(1000) }));
        // A session whose user logind does not know: every window.
        emit(
            &logind,
            "/org/freedesktop/login1/session/_9",
            session,
            "Lock",
            &(),
        )
        .await;
        assert_eq!(next(), Some(UnlockEvent::Locked { uid: None }));
        // A logout.
        let path = OwnedObjectPath::try_from(SESSION_PATH).unwrap();
        emit(
            &logind,
            "/org/freedesktop/login1",
            manager,
            "SessionRemoved",
            &("1", &path),
        )
        .await;
        assert_eq!(next(), Some(UnlockEvent::SessionRemoved));
        // A program that is not logind says the machine sleeps: ignored.
        let imposter = connect(&daemon).await;
        emit(
            &imposter,
            "/org/freedesktop/login1",
            manager,
            "PrepareForSleep",
            &true,
        )
        .await;
        emit(&imposter, SESSION_PATH, session, "Lock", &()).await;
        emit(
            &logind,
            "/org/freedesktop/login1",
            manager,
            "SessionRemoved",
            &("1", &path),
        )
        .await;
        assert_eq!(
            next(),
            Some(UnlockEvent::SessionRemoved),
            "nothing from the imposter"
        );
        // The machine sleeps, then wakes: the inhibitor is taken again.
        emit(
            &logind,
            "/org/freedesktop/login1",
            manager,
            "PrepareForSleep",
            &true,
        )
        .await;
        assert_eq!(next(), Some(UnlockEvent::PrepareForSleep));
        emit(
            &logind,
            "/org/freedesktop/login1",
            manager,
            "PrepareForSleep",
            &false,
        )
        .await;
    });
    assert!(eventually(|| inhibits.load(Ordering::SeqCst) == 2));
    assert_eq!(events.recv_timeout(Duration::from_millis(200)).ok(), None);
}

#[test]
fn the_users_with_sessions_come_from_logind() {
    let daemon = Daemon::start();
    let (_logind, _) = run(logind(&daemon));
    let sessions = LogindSessions::at(&daemon.address, Duration::from_secs(2));
    assert_eq!(sessions.users_with_sessions(), Some(vec![1000, 1001]));
    // Without logind there is no answer, which the manager reads as "close".
    let empty = Daemon::start();
    let started = Instant::now();
    assert_eq!(
        LogindSessions::at(&empty.address, Duration::from_millis(300)).users_with_sessions(),
        None
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}
