//! Whether a caller is at this machine, asked of logind: the Agent's own check that a `sudo` or
//! `session` caller sits in a session with a seat, not remote, and in front, before it starts the
//! camera or the fingerprint reader (ADR-0023, amendment of 2026-11-23; review finding R-04, #347).
//!
//! In plain words: logind is the systemd service that keeps one record per login session, with its
//! seat (the set of screen, keyboard and sensors that belong together) and whether the session came
//! in over the network. The PAM module already looks at that record for itself, but it runs inside
//! the caller's process. The Agent asks logind about the process id the bus daemon names, which the
//! caller cannot forge, and offers the PIN only when the answer is anything but "a seat at this
//! machine". It uses the system bus, never `/proc` or logind's files: the Agent's unit hides other
//! users' processes (`ProtectProc=invisible`) and its profile does not allow those files.
//!
//! The question is asked on the job's own thread and has a limit, so a slow or silent logind never
//! holds up a bus handler or another caller (finding R-20). Every answer that is not a clear "local"
//! is a refusal of the sensors, and a missing logind is one too ([fail closed]).
//!
//! The same module also listens to logind for the unlock state manager (`crate::unlock`, #502):
//! [`watch`] turns logind's signals into the events that end a user's unlock window. A session's
//! `Lock` signal or its `LockedHint` property turning true is a lock; `SessionRemoved` is a logout;
//! `PrepareForSleep(true)` is a suspend. While it watches it holds a *delay inhibitor* for sleep:
//! logind then waits, at most its `InhibitDelayMaxSec` (5 seconds by default), until the Agent lets
//! go, and the Agent lets go only after its closes have ended (`every_window_closes_before_suspend`).
//! Only signals that the bus says come from logind's own name are read, and a session's user is read
//! from logind, never from the message (`logind_signals_become_unlock_events`).
//!
//! For the virtual keys (`crate::vkey`, ADR-0025, #533), [`LogindFront`] reads the facts of every
//! session that decide who is in front, and [`watch_sessions`] says when any of them may have
//! changed: a session came or went, locked or unlocked, or its `Active` or `LockedHint` changed.
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))
//!
//! [fail closed]: https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/12-glossary.md#fail-closed

use std::collections::HashMap;
use std::sync::mpsc;
use std::time::Duration;

use zbus::Connection;
use zbus::{OwnedObjectPath, OwnedVariant};

use crate::audit::SensorsRefusal;
use crate::unlock::{Sessions, UnlockEvent};
use crate::vkey::SessionFacts;
use futures_lite::StreamExt;
use zbus::message::Type;
use zbus::{MatchRule, MessageStream, OwnedFd};

/// How long logind has to answer before the answer is "unknown": the limit of the amendment.
pub const ASK_LIMIT: Duration = Duration::from_millis(500);

/// The contexts in which the caller must be at this machine for a sensor to start. The login screen
/// has no session of the person yet, and the lock screen is left for later (the amendment's "Not
/// decided").
pub const NEEDS_LOCAL_SEAT: [&str; 2] = ["sudo", "session"];

/// Whether a prompt of `context` needs the caller to be at this machine.
pub fn needs_local_seat(context: &str) -> bool {
    NEEDS_LOCAL_SEAT.contains(&context)
}

/// Where the caller is, as far as logind says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locality {
    /// In a session with a seat, not remote, in front.
    Local,
    /// In a remote session.
    Remote,
    /// In a session without a seat, or in no session at all.
    NoSeat,
    /// In a session that is not the one in front.
    Inactive,
    /// logind did not say: not there, too slow, or not understood.
    Unknown,
}

impl Locality {
    /// Why the sensors are refused, `None` for [`Locality::Local`].
    pub fn refusal(self) -> Option<SensorsRefusal> {
        match self {
            Self::Local => None,
            Self::Remote => Some(SensorsRefusal::Remote),
            Self::NoSeat => Some(SensorsRefusal::NoSeat),
            Self::Inactive => Some(SensorsRefusal::Inactive),
            Self::Unknown => Some(SensorsRefusal::Unknown),
        }
    }
}

/// The verdict for a session's three facts, the first reason that applies: remote, then no seat, then
/// not in front (`a_session_is_local_only_when_it_has_a_seat_is_not_remote_and_is_in_front`).
pub fn judge(remote: bool, seat: &str, active: bool) -> Locality {
    if remote {
        Locality::Remote
    } else if seat.is_empty() {
        Locality::NoSeat
    } else if !active {
        Locality::Inactive
    } else {
        Locality::Local
    }
}

/// The verdict for a program that the service manager of `uid` started, from the facts of every
/// session (ADR-0023, amendment of 2026-12-24; #750). Such a program is in no session of its own,
/// and a shell over SSH can start one just as Plasma's menu does. So it counts as local only while
/// no session of the user is remote and the user's own session has a seat, is in front and is not
/// locked: a finger that unlocks the screen must not answer a waiting `sudo`.
pub fn judge_managed(uid: u32, sessions: &[SessionFacts]) -> Locality {
    let own = || {
        sessions
            .iter()
            .filter(|session| session.uid == uid && session.class == "user")
    };
    if sessions
        .iter()
        .any(|session| session.uid == uid && session.remote)
    {
        Locality::Remote
    } else if own().any(SessionFacts::is_in_front) {
        Locality::Local
    } else if own().any(|session| !session.seat.is_empty()) {
        Locality::Inactive
    } else {
        Locality::NoSeat
    }
}

/// Something that says where the process `pid` is, which asks for the user `subject`.
pub trait SessionProbe: Send + Sync {
    /// The locality of the process; [`Locality::Unknown`] when it cannot be told.
    fn locality(&self, pid: u32, subject: u32) -> Locality;
}

/// The probe that asks logind over the system bus.
pub struct LogindProbe {
    /// The bus to ask on: the system bus, or another address in a test.
    address: Option<String>,
    /// How long logind has to answer.
    limit: Duration,
}

impl LogindProbe {
    /// The probe of the Agent: the system bus and the limit of [`ASK_LIMIT`].
    pub fn system() -> Self {
        Self {
            address: None,
            limit: ASK_LIMIT,
        }
    }

    /// A probe that asks on the bus at `address`, with its own `limit`, for a test with a fake logind.
    pub fn at(address: &str, limit: Duration) -> Self {
        Self {
            address: Some(address.to_string()),
            limit,
        }
    }
}

impl SessionProbe for LogindProbe {
    fn locality(&self, pid: u32, subject: u32) -> Locality {
        let address = self.address.clone();
        // The question runs on a thread of its own so that the limit holds even when logind never
        // answers; such a thread is left to end by itself.
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(futures_lite::future::block_on(ask(address, pid, subject)));
        });
        receiver
            .recv_timeout(self.limit)
            .unwrap_or(Locality::Unknown)
    }
}

/// The name logind owns on the system bus.
const LOGIND: &str = "org.freedesktop.login1";

/// Asks logind for the session of `pid` and its facts; for a process in no session of its own, asks
/// [`ask_managed`].
async fn ask(address: Option<String>, pid: u32, subject: u32) -> Locality {
    let Ok(connection) = connect(address.as_deref()).await else {
        return Locality::Unknown;
    };
    let session = match connection
        .call_method(
            Some(LOGIND),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "GetSessionByPID",
            &(pid,),
        )
        .await
    {
        Ok(reply) => match reply.body().deserialize::<OwnedObjectPath>() {
            Ok(path) => path,
            Err(_) => return Locality::Unknown,
        },
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.login1.NoSessionForPID" =>
        {
            return ask_managed(&connection, pid, subject).await
        }
        Err(_) => return Locality::Unknown,
    };
    let Ok(reply) = connection
        .call_method(
            Some(LOGIND),
            session.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &("org.freedesktop.login1.Session",),
        )
        .await
    else {
        return Locality::Unknown;
    };
    let Ok(properties) = reply.body().deserialize::<HashMap<String, OwnedVariant>>() else {
        return Locality::Unknown;
    };
    // From systemd 256 the user's service manager may have a session of its own.
    if class_of(&properties).is_some_and(|class| class.starts_with("manager")) {
        return ask_managed(&connection, pid, subject).await;
    }
    match facts_of(&properties) {
        Some((remote, seat, active)) => judge(remote, &seat, active),
        None => Locality::Unknown,
    }
}

/// Where a process without a session of its own is: [`judge_managed`] when logind says that it belongs
/// to `subject`, and no seat when it belongs to nobody or to another user, whose session says nothing
/// about the person who is asked for (`a_program_of_another_users_service_manager_gets_no_sensor`).
async fn ask_managed(connection: &Connection, pid: u32, subject: u32) -> Locality {
    let reply = connection
        .call_method(
            Some(LOGIND),
            MANAGER_PATH,
            Some(MANAGER),
            "GetUserByPID",
            &(pid,),
        )
        .await;
    let user = match reply {
        Ok(reply) => match reply.body().deserialize::<OwnedObjectPath>() {
            Ok(path) => path,
            Err(_) => return Locality::Unknown,
        },
        Err(zbus::Error::MethodError(name, _, _))
            if name.as_str() == "org.freedesktop.login1.NoUserForPID" =>
        {
            return Locality::NoSeat
        }
        Err(_) => return Locality::Unknown,
    };
    if user.as_str() != format!("{MANAGER_PATH}/user/_{subject}") {
        return Locality::NoSeat;
    }
    match sessions_on(connection).await {
        Some(sessions) => judge_managed(subject, &sessions),
        None => Locality::Unknown,
    }
}

/// The object path of logind's manager.
const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The interface of logind's manager.
const MANAGER: &str = "org.freedesktop.login1.Manager";

/// The interface of a logind session.
const SESSION: &str = "org.freedesktop.login1.Session";

/// logind's list of sessions, asked over the system bus for the unlock state manager.
pub struct LogindSessions {
    /// The bus to ask on: the system bus, or another address in a test.
    address: Option<String>,
    /// How long logind has to answer.
    limit: Duration,
}

impl LogindSessions {
    /// The list of the Agent: the system bus and the limit of [`ASK_LIMIT`].
    pub fn system() -> Self {
        Self {
            address: None,
            limit: ASK_LIMIT,
        }
    }

    /// The list on the bus at `address`, with its own `limit`, for a test with a fake logind.
    pub fn at(address: &str, limit: Duration) -> Self {
        Self {
            address: Some(address.to_string()),
            limit,
        }
    }
}

impl Sessions for LogindSessions {
    /// The users of logind's `ListSessions`, asked on a thread of its own so that the limit holds;
    /// `None` when logind does not answer in time or answers something else.
    fn users_with_sessions(&self) -> Option<Vec<u32>> {
        let address = self.address.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(futures_lite::future::block_on(list_users(address)));
        });
        receiver.recv_timeout(self.limit).ok().flatten()
    }
}

/// Connects to the system bus, or to `address` in a test.
async fn connect(address: Option<&str>) -> zbus::Result<Connection> {
    match address {
        Some(address) => zbus::connection::Builder::address(address).build().await,
        None => Connection::system().await,
    }
}

/// The users of logind's sessions, each once.
async fn list_users(address: Option<String>) -> Option<Vec<u32>> {
    let connection = connect(address.as_deref()).await.ok()?;
    let reply = connection
        .call_method(
            Some(LOGIND),
            MANAGER_PATH,
            Some(MANAGER),
            "ListSessions",
            &(),
        )
        .await
        .ok()?;
    let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
        reply.body().deserialize().ok()?;
    let mut users: Vec<u32> = sessions.into_iter().map(|session| session.1).collect();
    users.sort_unstable();
    users.dedup();
    Some(users)
}

/// The user of the logind session at `path`, read from logind's `User` property; `None` when logind
/// does not say.
async fn user_of(connection: &Connection, path: &str) -> Option<u32> {
    let reply = connection
        .call_method(
            Some(LOGIND),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(SESSION, "User"),
        )
        .await
        .ok()?;
    let value: OwnedVariant = reply.body().deserialize().ok()?;
    let (uid, _path): (u32, OwnedObjectPath) = value.try_clone().ok()?.try_into().ok()?;
    Some(uid)
}

/// Whether a `PropertiesChanged` of `interface` with `changed` says a session is now locked: its
/// `LockedHint` turned true. A change to false, or of another property, is no lock
/// (`a_locked_hint_closes_the_window`).
fn locked_hint_turned_on(interface: &str, changed: &HashMap<String, OwnedVariant>) -> bool {
    interface == SESSION
        && changed
            .get("LockedHint")
            .and_then(|value| bool::try_from(value).ok())
            .unwrap_or(false)
}

/// Asks logind for a delay inhibitor of sleep; `None` when it refuses or does not answer, and the
/// Agent then closes as fast as it can when the machine sleeps, without logind waiting for it.
async fn inhibit(connection: &Connection) -> Option<OwnedFd> {
    let reply = connection
        .call_method(
            Some(LOGIND),
            MANAGER_PATH,
            Some(MANAGER),
            "Inhibit",
            &(
                "sleep",
                "Linux Hello",
                "Ends the biometric unlock windows before the machine sleeps",
                "delay",
            ),
        )
        .await;
    match reply.and_then(|reply| reply.body().deserialize::<OwnedFd>()) {
        Ok(fd) => Some(fd),
        Err(error) => {
            eprintln!("linuxhello-agent: logind gave no delay inhibitor for sleep: {error}");
            None
        }
    }
}

/// Watches logind on the system bus, or on `address` in a test, and gives every event that ends a
/// unlock window to `on_event`, which closes the windows and returns when it is done. It holds a
/// delay inhibitor for sleep, let go only after `on_event` returned for `PrepareForSleep(true)`,
/// and taken again on `PrepareForSleep(false)`. A session whose user logind does not say gives a
/// lock of every window.
///
/// # Errors
///
/// When the bus cannot be reached or the match cannot be added; it returns when the bus closes.
pub async fn watch(
    address: Option<&str>,
    mut on_event: impl FnMut(UnlockEvent),
) -> zbus::Result<()> {
    let connection = connect(address).await?;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(LOGIND)
        .path_namespace(MANAGER_PATH)
        .build()?;
    let mut stream = MessageStream::for_match_rule(rule, &connection, None).await?;
    let mut inhibitor = inhibit(&connection).await;
    while let Some(message) = stream.next().await {
        let Ok(message) = message else { continue };
        let header = message.header();
        let (Some(interface), Some(member), Some(path)) =
            (header.interface(), header.member(), header.path())
        else {
            continue;
        };
        let path = path.to_string();
        match (interface.as_str(), member.as_str()) {
            (MANAGER, "PrepareForSleep") => match message.body().deserialize::<bool>() {
                Ok(true) => {
                    on_event(UnlockEvent::PrepareForSleep);
                    // Letting go of the inhibitor lets the machine sleep: only now.
                    drop(inhibitor.take());
                }
                Ok(false) => {
                    if inhibitor.is_none() {
                        inhibitor = inhibit(&connection).await;
                    }
                }
                Err(_) => {}
            },
            (MANAGER, "SessionRemoved") => on_event(UnlockEvent::SessionRemoved),
            (SESSION, "Lock") => {
                let uid = user_of(&connection, &path).await;
                on_event(UnlockEvent::Locked { uid });
            }
            ("org.freedesktop.DBus.Properties", "PropertiesChanged") => {
                let Ok((changed_interface, changed, _)) =
                    message
                        .body()
                        .deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>()
                else {
                    continue;
                };
                if locked_hint_turned_on(&changed_interface, &changed) {
                    let uid = user_of(&connection, &path).await;
                    on_event(UnlockEvent::Locked { uid });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The interface of D-Bus properties.
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The facts of logind's sessions that decide who holds a virtual key, asked over the system bus.
pub struct LogindFront {
    /// The bus to ask on: the system bus, or another address in a test.
    address: Option<String>,
    /// How long logind has to answer all the questions of one reading.
    limit: Duration,
}

impl LogindFront {
    /// The reader of the Agent: the system bus and the limit of [`ASK_LIMIT`].
    pub fn system() -> Self {
        Self {
            address: None,
            limit: ASK_LIMIT,
        }
    }

    /// The reader on the bus at `address`, with its own `limit`, for a test with a fake logind.
    pub fn at(address: &str, limit: Duration) -> Self {
        Self {
            address: Some(address.to_string()),
            limit,
        }
    }

    /// The facts of every session, read on a thread of its own so that the limit holds; `None`
    /// when logind does not answer in time, or any answer is missing or of another type.
    pub fn sessions(&self) -> Option<Vec<SessionFacts>> {
        let address = self.address.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(futures_lite::future::block_on(read_sessions(address)));
        });
        receiver.recv_timeout(self.limit).ok().flatten()
    }
}

/// `ListSessions`, then the properties of each session.
async fn read_sessions(address: Option<String>) -> Option<Vec<SessionFacts>> {
    sessions_on(&connect(address.as_deref()).await.ok()?).await
}

/// [`read_sessions`] over a `connection` that is there already.
async fn sessions_on(connection: &Connection) -> Option<Vec<SessionFacts>> {
    let reply = connection
        .call_method(
            Some(LOGIND),
            MANAGER_PATH,
            Some(MANAGER),
            "ListSessions",
            &(),
        )
        .await
        .ok()?;
    let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
        reply.body().deserialize().ok()?;
    let mut facts = Vec::with_capacity(sessions.len());
    for (_id, _uid, _name, _seat, path) in sessions {
        let reply = connection
            .call_method(
                Some(LOGIND),
                path.as_str(),
                Some(PROPERTIES),
                "GetAll",
                &(SESSION,),
            )
            .await
            .ok()?;
        let properties: HashMap<String, OwnedVariant> = reply.body().deserialize().ok()?;
        facts.push(session_facts(&properties)?);
    }
    Some(facts)
}

/// The facts of one session from its properties, `None` when one is missing or has another type
/// (`a_session_without_all_its_facts_is_no_reading`). The user is logind's `User`, never the
/// uid in the list.
fn session_facts(properties: &HashMap<String, OwnedVariant>) -> Option<SessionFacts> {
    let (uid, _user): (u32, OwnedObjectPath) =
        properties.get("User")?.try_clone().ok()?.try_into().ok()?;
    let (seat, _seat): (String, OwnedObjectPath) =
        properties.get("Seat")?.try_clone().ok()?.try_into().ok()?;
    let class = class_of(properties)?;
    Some(SessionFacts {
        uid,
        seat,
        class,
        active: bool::try_from(properties.get("Active")?).ok()?,
        locked: bool::try_from(properties.get("LockedHint")?).ok()?,
        remote: bool::try_from(properties.get("Remote")?).ok()?,
    })
}

/// Whether a `PropertiesChanged` of `interface` may change who is in front: a session's `Active`
/// or `LockedHint` changed or was invalidated (`only_active_and_locked_hint_change_who_is_in_front`).
fn changes_who_is_in_front(
    interface: &str,
    changed: &HashMap<String, OwnedVariant>,
    invalidated: &[String],
) -> bool {
    interface == SESSION
        && ["Active", "LockedHint"]
            .iter()
            .any(|name| changed.contains_key(*name) || invalidated.iter().any(|i| i == name))
}

/// Watches logind on the system bus, or on `address` in a test, and calls `on_change` once as soon
/// as it listens, so that the first reading misses nothing, and again after each signal from
/// logind that may change who is in front: `SessionNew`, `SessionRemoved`, a session's `Lock` or
/// `Unlock`, and a change of its `Active` or `LockedHint`. Signals from anyone but logind's own
/// name are not heard.
///
/// # Errors
///
/// When the bus cannot be reached or the match cannot be added; it returns when the bus closes.
pub async fn watch_sessions(
    address: Option<&str>,
    mut on_change: impl FnMut(),
) -> zbus::Result<()> {
    let connection = connect(address).await?;
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender(LOGIND)
        .path_namespace(MANAGER_PATH)
        .build()?;
    let mut stream = MessageStream::for_match_rule(rule, &connection, None).await?;
    on_change();
    while let Some(message) = stream.next().await {
        let Ok(message) = message else { continue };
        let header = message.header();
        let (Some(interface), Some(member)) = (header.interface(), header.member()) else {
            continue;
        };
        match (interface.as_str(), member.as_str()) {
            (MANAGER, "SessionNew" | "SessionRemoved") | (SESSION, "Lock" | "Unlock") => {
                on_change();
            }
            (PROPERTIES, "PropertiesChanged") => {
                let Ok((changed_interface, changed, invalidated)) =
                    message
                        .body()
                        .deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>()
                else {
                    continue;
                };
                if changes_who_is_in_front(&changed_interface, &changed, &invalidated) {
                    on_change();
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// The `Class` of a session from its properties.
fn class_of(properties: &HashMap<String, OwnedVariant>) -> Option<String> {
    String::try_from(properties.get("Class")?.try_clone().ok()?).ok()
}

/// `Remote`, the id of `Seat` and `Active` from the properties of a session, `None` when one is
/// missing or has another type (`a_session_without_the_three_facts_is_unknown`).
fn facts_of(properties: &HashMap<String, OwnedVariant>) -> Option<(bool, String, bool)> {
    let remote = bool::try_from(properties.get("Remote")?).ok()?;
    let active = bool::try_from(properties.get("Active")?).ok()?;
    let (seat, _path): (String, OwnedObjectPath) =
        properties.get("Seat")?.try_clone().ok()?.try_into().ok()?;
    Some((remote, seat, active))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sudo_and_session_need_a_seat() {
        assert!(needs_local_seat("sudo") && needs_local_seat("session"));
        assert!(!needs_local_seat("login") && !needs_local_seat("unlock"));
        assert!(!needs_local_seat("") && !needs_local_seat("Sudo"));
    }

    #[test]
    fn a_locked_hint_closes_the_window() {
        let hint = |value: bool| {
            let mut changed = HashMap::new();
            changed.insert("LockedHint".to_string(), OwnedVariant::from(value));
            changed
        };
        assert!(locked_hint_turned_on(SESSION, &hint(true)));
        assert!(
            !locked_hint_turned_on(SESSION, &hint(false)),
            "an unlock opens nothing"
        );
        assert!(
            !locked_hint_turned_on(MANAGER, &hint(true)),
            "another interface"
        );
        let mut other = HashMap::new();
        other.insert("Active".to_string(), OwnedVariant::from(true));
        assert!(!locked_hint_turned_on(SESSION, &other));
    }

    #[test]
    fn only_active_and_locked_hint_change_who_is_in_front() {
        let one = |name: &str| {
            let mut changed = HashMap::new();
            changed.insert(name.to_string(), OwnedVariant::from(true));
            changed
        };
        assert!(changes_who_is_in_front(SESSION, &one("Active"), &[]));
        assert!(changes_who_is_in_front(SESSION, &one("LockedHint"), &[]));
        assert!(changes_who_is_in_front(
            SESSION,
            &HashMap::new(),
            &["Active".to_string()]
        ));
        assert!(!changes_who_is_in_front(SESSION, &one("IdleHint"), &[]));
        assert!(!changes_who_is_in_front(MANAGER, &one("Active"), &[]));
    }

    #[test]
    fn a_session_without_all_its_facts_is_no_reading() {
        assert_eq!(session_facts(&HashMap::new()), None);
        let mut properties = HashMap::new();
        properties.insert("Active".to_string(), OwnedVariant::from(true));
        properties.insert("LockedHint".to_string(), OwnedVariant::from(false));
        properties.insert("Remote".to_string(), OwnedVariant::from(false));
        assert_eq!(
            session_facts(&properties),
            None,
            "User, Seat and Class are missing"
        );
    }

    #[test]
    fn a_session_without_the_three_facts_is_unknown() {
        assert_eq!(facts_of(&HashMap::new()), None);
        let mut properties = HashMap::new();
        properties.insert("Remote".to_string(), OwnedVariant::from(false));
        assert_eq!(facts_of(&properties), None, "Active and Seat are missing");
    }

    #[test]
    fn every_verdict_but_local_is_a_refusal_with_its_word() {
        assert_eq!(Locality::Local.refusal(), None);
        for locality in [
            Locality::Remote,
            Locality::NoSeat,
            Locality::Inactive,
            Locality::Unknown,
        ] {
            assert!(locality.refusal().is_some(), "{locality:?}");
        }
    }
}
