//! The virtual keys follow logind (ADR-0025, decisions 3, 4 and 5; #533): the Agent's manager reads
//! a fake logind, hears its signals and calls a fake helper's `CreateKey` and `RemoveKey`, so that
//! only the user in front on a seat and unlocked holds a key, and a key is gone within a tenth of a
//! second after its owner locks or switches away (the ADR's example; spike 0138 measured 0.04 s).
//! The bus is a real private `dbus-daemon`. Needs the `dbus-daemon` binary (package `dbus-daemon`).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{connect, run, Daemon};
use linuxhello_agent::bus::logind::{watch_sessions, LogindFront};
use linuxhello_agent::vkey::{CtapHelper, VirtualKeys};
use linuxhello_dbus::{CTAP_BUS_NAME, CTAP_OBJECT_PATH};
use zbus::connection::Builder;
use zbus::{Connection, OwnedObjectPath, OwnedVariant};

/// The limit of every call in these tests: long enough for a loaded machine, short enough for the
/// silent-logind test.
const LIMIT: Duration = Duration::from_millis(300);

/// The ADR's bound from a lock or a switch to the key being gone.
const GONE_WITHIN: Duration = Duration::from_millis(100);

const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// One fake session.
#[derive(Clone)]
struct Facts {
    uid: u32,
    seat: String,
    class: String,
    active: bool,
    locked: bool,
    remote: bool,
}

/// A local user session on seat0, in front or not.
fn on_seat(uid: u32, active: bool) -> Facts {
    Facts {
        uid,
        seat: "seat0".to_string(),
        class: "user".to_string(),
        active,
        locked: false,
        remote: false,
    }
}

/// What the fake logind says: its sessions, and whether it has stopped answering.
#[derive(Default)]
struct State {
    sessions: Mutex<Vec<Facts>>,
    silent: AtomicBool,
}

impl State {
    fn change(&self, index: usize, change: impl FnOnce(&mut Facts)) {
        change(&mut self.sessions.lock().unwrap()[index]);
    }
}

/// The object path of session `index`.
fn path(index: usize) -> String {
    format!("/org/freedesktop/login1/session/_{index}")
}

/// The fake `org.freedesktop.login1.Manager`.
struct Manager(Arc<State>);

#[zbus::interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    /// Every session; a silent logind never answers. It waits without blocking a thread, because
    /// the bus connections of every test in this process share one reactor.
    async fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
        if self.0.silent.load(Ordering::SeqCst) {
            futures_lite::future::pending::<()>().await;
        }
        let sessions = self.0.sessions.lock().unwrap();
        sessions
            .iter()
            .enumerate()
            .map(|(index, facts)| {
                (
                    index.to_string(),
                    facts.uid,
                    format!("user{}", facts.uid),
                    facts.seat.clone(),
                    OwnedObjectPath::try_from(path(index)).unwrap(),
                )
            })
            .collect()
    }
}

/// One fake `org.freedesktop.login1.Session`.
struct Session(Arc<State>, usize);

impl Session {
    fn facts(&self) -> Facts {
        self.0.sessions.lock().unwrap()[self.1].clone()
    }
}

#[zbus::interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        let uid = self.facts().uid;
        (
            uid,
            OwnedObjectPath::try_from(format!("/org/freedesktop/login1/user/_{uid}")).unwrap(),
        )
    }
    #[zbus(property)]
    fn seat(&self) -> (String, OwnedObjectPath) {
        let seat = self.facts().seat;
        let path = if seat.is_empty() {
            "/".to_string()
        } else {
            format!("/org/freedesktop/login1/seat/{seat}")
        };
        (seat, OwnedObjectPath::try_from(path).unwrap())
    }
    #[zbus(property)]
    fn class(&self) -> String {
        self.facts().class
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        self.facts().active
    }
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.facts().locked
    }
    #[zbus(property)]
    fn remote(&self) -> bool {
        self.facts().remote
    }
}

/// One call the fake helper received, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Create(u32),
    Remove(u32),
}

/// The fake helper: records each call with the time it arrived.
#[derive(Clone, Default)]
struct Helper(Arc<Mutex<Vec<(Call, Instant)>>>);

impl Helper {
    fn calls(&self) -> Vec<Call> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(call, _)| *call)
            .collect()
    }
    fn time_of(&self, wanted: Call, after: Instant) -> Option<Instant> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|(call, at)| *call == wanted && *at >= after)
            .map(|(_, at)| *at)
    }
}

#[zbus::interface(name = "io.github.LinuxHello.Ctap1")]
impl Helper {
    fn create_key(&self, uid: u32) {
        self.0
            .lock()
            .unwrap()
            .push((Call::Create(uid), Instant::now()));
    }
    fn remove_key(&self, uid: u32) {
        self.0
            .lock()
            .unwrap()
            .push((Call::Remove(uid), Instant::now()));
    }
}

/// The fake logind with `sessions`, the fake helper, and the Agent's manager, all on `daemon`.
struct World {
    logind: Connection,
    _helper_connection: Connection,
    state: Arc<State>,
    helper: Helper,
}

fn world(daemon: &Daemon, sessions: Vec<Facts>) -> World {
    let state = Arc::new(State::default());
    let count = sessions.len();
    *state.sessions.lock().unwrap() = sessions;
    let helper = Helper::default();
    let (logind, helper_connection) = run(async {
        let mut builder = Builder::address(daemon.address.as_str())
            .name("org.freedesktop.login1")
            .serve_at("/org/freedesktop/login1", Manager(Arc::clone(&state)));
        for index in 0..count {
            builder = builder.serve_at(path(index), Session(Arc::clone(&state), index));
        }
        let logind = builder.build().await.expect("serve the fake logind");
        let helper_connection = Builder::address(daemon.address.as_str())
            .name(CTAP_BUS_NAME)
            .serve_at(CTAP_OBJECT_PATH, helper.clone())
            .build()
            .await
            .expect("serve the fake helper");
        (logind, helper_connection)
    });
    let address = daemon.address.clone();
    std::thread::spawn(move || {
        let front = LogindFront::at(&address, LIMIT);
        let mut keys = VirtualKeys::new(CtapHelper::at(&address, LIMIT));
        let _ = run(watch_sessions(Some(&address), || {
            keys.refresh(front.sessions());
        }));
    });
    World {
        logind,
        _helper_connection: helper_connection,
        state,
        helper,
    }
}

/// Emits `member` of `interface` at `path` from `connection`.
fn emit<B: serde::Serialize + zbus::zvariant::DynamicType>(
    connection: &Connection,
    path: &str,
    interface: &str,
    member: &str,
    body: &B,
) {
    run(connection.emit_signal(None::<&str>, path, interface, member, body)).expect("emit");
}

/// A `PropertiesChanged` of a session's `name`.
fn changed(name: &str, value: bool) -> (&'static str, HashMap<String, OwnedVariant>, Vec<String>) {
    let mut changed = HashMap::new();
    changed.insert(name.to_string(), OwnedVariant::from(value));
    (SESSION, changed, Vec::new())
}

/// Waits up to two seconds for `condition`.
fn eventually(condition: impl Fn() -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn the_key_is_gone_within_a_tenth_of_a_second_after_the_owner_locks() {
    let daemon = Daemon::start();
    let world = world(&daemon, vec![on_seat(1000, true)]);
    assert!(eventually(|| world.helper.calls() == [Call::Create(1000)]));
    world.state.change(0, |facts| facts.locked = true);
    let locked = Instant::now();
    emit(
        &world.logind,
        &path(0),
        PROPERTIES,
        "PropertiesChanged",
        &changed("LockedHint", true),
    );
    assert!(eventually(|| world
        .helper
        .time_of(Call::Remove(1000), locked)
        .is_some()));
    let gone = world.helper.time_of(Call::Remove(1000), locked).unwrap() - locked;
    assert!(gone < GONE_WITHIN, "the key was gone after {gone:?}");
}

#[test]
fn the_key_is_gone_within_a_tenth_of_a_second_after_the_owner_switches_away() {
    let daemon = Daemon::start();
    let world = world(&daemon, vec![on_seat(1000, true)]);
    assert!(eventually(|| world.helper.calls() == [Call::Create(1000)]));
    world.state.change(0, |facts| facts.active = false);
    let switched = Instant::now();
    emit(
        &world.logind,
        &path(0),
        PROPERTIES,
        "PropertiesChanged",
        &changed("Active", false),
    );
    assert!(eventually(|| world
        .helper
        .time_of(Call::Remove(1000), switched)
        .is_some()));
    let gone = world.helper.time_of(Call::Remove(1000), switched).unwrap() - switched;
    assert!(gone < GONE_WITHIN, "the key was gone after {gone:?}");
}

#[test]
fn the_key_moves_when_another_user_comes_to_the_front() {
    let daemon = Daemon::start();
    let world = world(&daemon, vec![on_seat(1000, true), on_seat(1001, false)]);
    // The first reading also removes any key a previous Agent left for the user in the back.
    assert!(eventually(
        || world.helper.calls() == [Call::Remove(1001), Call::Create(1000)]
    ));
    world.state.change(0, |facts| facts.active = false);
    world.state.change(1, |facts| facts.active = true);
    emit(
        &world.logind,
        &path(0),
        PROPERTIES,
        "PropertiesChanged",
        &changed("Active", false),
    );
    emit(
        &world.logind,
        &path(1),
        PROPERTIES,
        "PropertiesChanged",
        &changed("Active", true),
    );
    assert!(eventually(|| world.helper.calls().len() == 4));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        world.helper.calls(),
        [
            Call::Remove(1001),
            Call::Create(1000),
            Call::Remove(1000),
            Call::Create(1001)
        ],
        "the first key goes before the second exists, and nothing more"
    );
}

#[test]
fn a_seatless_or_greeter_session_gets_no_key() {
    let daemon = Daemon::start();
    let seatless = Facts {
        seat: String::new(),
        ..on_seat(1000, true)
    };
    let greeter = Facts {
        class: "greeter".to_string(),
        ..on_seat(1001, true)
    };
    let remote = Facts {
        remote: true,
        seat: String::new(),
        ..on_seat(1002, true)
    };
    let world = world(&daemon, vec![seatless, greeter, remote]);
    assert!(eventually(|| world.helper.calls().len() == 3));
    let new = OwnedObjectPath::try_from(path(0)).unwrap();
    emit(
        &world.logind,
        "/org/freedesktop/login1",
        MANAGER,
        "SessionNew",
        &("0", &new),
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        world
            .helper
            .calls()
            .iter()
            .all(|call| matches!(call, Call::Remove(_))),
        "no key was created: {:?}",
        world.helper.calls()
    );
}

#[test]
fn a_signal_from_anyone_but_logind_changes_nothing() {
    let daemon = Daemon::start();
    let world = world(&daemon, vec![on_seat(1000, true)]);
    assert!(eventually(|| world.helper.calls() == [Call::Create(1000)]));
    world.state.change(0, |facts| facts.locked = true);
    let imposter = run(connect(&daemon));
    emit(&imposter, &path(0), SESSION, "Lock", &());
    emit(
        &imposter,
        &path(0),
        PROPERTIES,
        "PropertiesChanged",
        &changed("LockedHint", true),
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(world.helper.calls(), [Call::Create(1000)], "nothing heard");
    // The same signal from logind is heard.
    emit(&world.logind, &path(0), SESSION, "Lock", &());
    assert!(eventually(
        || world.helper.calls() == [Call::Create(1000), Call::Remove(1000)]
    ));
}

#[test]
fn a_silent_logind_removes_every_key() {
    let daemon = Daemon::start();
    let world = world(&daemon, vec![on_seat(1000, true)]);
    assert!(eventually(|| world.helper.calls() == [Call::Create(1000)]));
    // logind still says the session is in front, but stops answering in time.
    world.state.silent.store(true, Ordering::SeqCst);
    emit(&world.logind, &path(0), SESSION, "Unlock", &());
    assert!(eventually(
        || world.helper.calls() == [Call::Create(1000), Call::Remove(1000)]
    ));
}
