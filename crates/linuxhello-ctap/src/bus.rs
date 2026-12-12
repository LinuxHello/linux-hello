//! The interface `io.github.LinuxHello.Ctap1` through which the Agent asks the helper to create and
//! remove a user's virtual security key (ADR-0030, decision 2; #543).
//!
//! C4 component: `ctapKeyInterface`
//!
//! In plain words: the Agent decides when a user's key should exist, only while that user's
//! session is in front and unlocked (ADR-0025). It tells the helper with two calls on the system
//! bus, `CreateKey(uid)` and `RemoveKey(uid)`. The helper keeps at most one key per uid, and only
//! the keys it was asked for; when it starts, no key exists.
//!
//! The interface does not check who calls: the bus policy `io.github.LinuxHello.Ctap1.conf` lets
//! only the Agent's account call it (#552). It does check the uid: a uid that has no line in
//! `/etc/passwd`, and root, are refused. Users that only another name service knows (LDAP, sssd)
//! are refused too; that is a known limit.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use futures_lite::StreamExt;
use linuxhello_dbus::{AGENT_BUS_NAME, AGENT_INTERFACE, AGENT_OBJECT_PATH, SIGNAL_CTAP_STATUS};
use zbus::connection::Builder;
use zbus::message::Type;
use zbus::{interface, Connection, Message, MessageStream};

use crate::agent::BusAgent;
use crate::requests::RequestNumbers;
use crate::{Created, Error, Keys, Removed, Split, Uhid};

/// The helper's bus name, object path and interface (ADR-0030, decision 1). They live in
/// `linuxhello-dbus`, next to the Agent's own names, because the Agent calls them too (#566).
pub use linuxhello_dbus::{CTAP_BUS_NAME, CTAP_INTERFACE, CTAP_OBJECT_PATH};

/// The errors of the interface, under `io.github.LinuxHello.Error`, from the Agent's closed set
/// (`linuxhello_dbus::ERRORS`). A caller matches the name; the text is fixed.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.LinuxHello.Error")]
pub enum CtapError {
    /// An error of the bus connection itself.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The uid names no user, or names root.
    InvalidArgument(String),
    /// `/dev/uhid` could not be opened or written; no key exists for the uid.
    Unavailable(String),
}

/// Whether `uid` names a user other than root in `passwd`, the text of `/etc/passwd`.
#[must_use]
pub fn names_a_user(uid: u32, passwd: &str) -> bool {
    uid != 0
        && passwd.lines().any(|line| {
            let mut fields = line.split(':');
            let name = fields.next().unwrap_or_default();
            !name.is_empty()
                && !name.starts_with('#')
                && fields.nth(1).and_then(|f| f.parse::<u32>().ok()) == Some(uid)
        })
}

/// The key set as the interface uses it, so that the interface itself is not generic.
trait KeySet: Send {
    /// See [`Keys::create`].
    fn create(&mut self, uid: u32) -> Result<Created, Error>;
    /// See [`Keys::remove`].
    fn remove(&mut self, uid: u32) -> Removed;
    /// See [`Keys::status`].
    fn status(&self, request: u32, status: u8);
}

impl<U> KeySet for Keys<U>
where
    U: Uhid + Send,
    U::Device: Send,
{
    fn create(&mut self, uid: u32) -> Result<Created, Error> {
        Keys::create(self, uid)
    }
    fn remove(&mut self, uid: u32) -> Removed {
        Keys::remove(self, uid)
    }
    fn status(&self, request: u32, status: u8) {
        Keys::status(self, request, status);
    }
}

/// The key set, shared by the interface and the reader of the Agent's `CtapStatus` signals.
type Shared = Arc<Mutex<Box<dyn KeySet>>>;

/// The key set, even if an earlier holder panicked: the set itself stays consistent, because every
/// change to it is one map insert or remove.
fn lock(keys: &Shared) -> MutexGuard<'_, Box<dyn KeySet>> {
    keys.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The object served at [`CTAP_OBJECT_PATH`].
struct Ctap {
    /// The keys that exist now.
    keys: Shared,
    /// Reads the text of `/etc/passwd` on each call; a stand-in in tests.
    passwd: Box<dyn Fn() -> String + Send + Sync>,
}

impl Ctap {
    /// The key set.
    fn keys(&self) -> MutexGuard<'_, Box<dyn KeySet>> {
        lock(&self.keys)
    }
}

#[interface(name = "io.github.LinuxHello.Ctap1")]
impl Ctap {
    /// Creates the key of `uid`, unless it already has one. Success means the key exists.
    fn create_key(&self, uid: u32) -> Result<(), CtapError> {
        if !names_a_user(uid, &(self.passwd)()) {
            return Err(CtapError::InvalidArgument("no such user".to_string()));
        }
        self.keys()
            .create(uid)
            .map(|_| ())
            .map_err(|_| CtapError::Unavailable("cannot create the security key".to_string()))
    }

    /// Removes the key of `uid`, if it has one.
    fn remove_key(&self, uid: u32) {
        let _ = self.keys().remove(uid);
    }
}

/// Owns [`CTAP_BUS_NAME`] on the bus of `builder` and serves the interface over `keys`. `passwd`
/// returns the text of `/etc/passwd`; it is read on each `CreateKey`. No key is created here.
///
/// # Errors
///
/// Any error of the bus: the connection, or the name already owned.
pub async fn serve<U>(
    builder: Builder<'_>,
    keys: Keys<U>,
    passwd: impl Fn() -> String + Send + Sync + 'static,
) -> zbus::Result<Connection>
where
    U: Uhid + Send + 'static,
    U::Device: Send + 'static,
{
    let ctap = Ctap {
        keys: Arc::new(Mutex::new(Box::new(keys))),
        passwd: Box::new(passwd),
    };
    builder
        .name(CTAP_BUS_NAME)
        .serve_at(CTAP_OBJECT_PATH, ctap)
        .build()
        .await
}

/// Like [`serve`], with a runner for each key that calls the Agent on this same connection
/// (#576): the keys are made with [`Keys::with_runners`] and a [`BusAgent`], and the Agent's
/// `CtapStatus` signals reach [`Keys::status`].
///
/// The connection is built first, then the interface is served, then [`CTAP_BUS_NAME`] is
/// requested, so no call can arrive before the object exists. A thread reads the connection's
/// messages for the rest of its life and passes on each `CtapStatus` it can attribute to the
/// Agent: a signal on the Agent's path and interface, with a body of exactly `(u, y)`, from the
/// current owner of `io.github.LinuxHello.Agent1`. Anything else is dropped.
///
/// # Errors
///
/// Any error of the bus: the connection, or the name already owned.
pub async fn serve_keys<U>(
    builder: Builder<'_>,
    uhid: U,
    passwd: impl Fn() -> String + Send + Sync + 'static,
) -> zbus::Result<Connection>
where
    U: Uhid + Send + 'static,
    U::Device: Split + Send + 'static,
{
    let connection = builder.build().await?;
    let keys = Keys::with_runners(
        uhid,
        Arc::new(BusAgent::new(&connection)),
        Arc::new(RequestNumbers::default()),
    );
    let keys: Shared = Arc::new(Mutex::new(Box::new(keys)));
    // The stream exists before the name is owned, so no signal is missed after that.
    let stream = MessageStream::from(&connection);
    connection
        .object_server()
        .at(
            CTAP_OBJECT_PATH,
            Ctap {
                keys: Arc::clone(&keys),
                passwd: Box::new(passwd),
            },
        )
        .await?;
    connection.request_name(CTAP_BUS_NAME).await?;
    let bus = connection.clone();
    thread::Builder::new()
        .name("ctap-status".to_string())
        .spawn(move || futures_lite::future::block_on(pass_statuses(stream, &bus, &keys)))
        .map_err(|e| zbus::Error::Failure(e.to_string()))?;
    Ok(connection)
}

/// Reads `stream` until it ends and passes each accepted `CtapStatus` to `keys`.
async fn pass_statuses(mut stream: MessageStream, bus: &Connection, keys: &Shared) {
    while let Some(message) = stream.next().await {
        let Ok(message) = message else { continue };
        if let Some((request, status)) = from_the_agent(&message, bus).await {
            lock(keys).status(request, status);
        }
    }
}

/// The `(request, status)` of `message` when it is a `CtapStatus` the helper may act on: a
/// signal on the Agent's path and interface whose body is exactly `(u, y)`, sent by the current
/// owner of [`AGENT_BUS_NAME`], which is asked again for every signal. Anything else is `None`
/// and dropped (AGENTS.md invariant 3).
async fn from_the_agent(message: &Message, bus: &Connection) -> Option<(u32, u8)> {
    let header = message.header();
    if message.message_type() != Type::Signal
        || header.path().map(|p| p.as_str()) != Some(AGENT_OBJECT_PATH)
        || header.interface().map(|i| i.as_str()) != Some(AGENT_INTERFACE)
        || header.member().map(|m| m.as_str()) != Some(SIGNAL_CTAP_STATUS)
    {
        return None;
    }
    let body = message.body();
    if body.signature() != <(u32, u8) as zbus::zvariant::Type>::SIGNATURE {
        return None;
    }
    let sender = header.sender()?;
    let owner = zbus::fdo::DBusProxy::new(bus)
        .await
        .ok()?
        .get_name_owner(AGENT_BUS_NAME.try_into().ok()?)
        .await
        .ok()?;
    if owner.as_str() != sender.as_str() {
        return None;
    }
    body.deserialize::<(u32, u8)>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uid_names_a_user_only_with_a_passwd_line_and_never_root() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/sh\n# bo:x:1001:1001\nbroken\n:x:7:7\n";
        assert!(names_a_user(1000, passwd));
        assert!(!names_a_user(0, passwd));
        assert!(!names_a_user(1001, passwd));
        assert!(!names_a_user(7, passwd));
        assert!(!names_a_user(1000, ""));
    }

    #[test]
    fn the_error_names_are_in_the_agents_closed_set() {
        assert_eq!(linuxhello_dbus::ERROR_PREFIX, "io.github.LinuxHello.Error");
        for name in ["InvalidArgument", "Unavailable"] {
            assert!(linuxhello_dbus::ERRORS.contains(&name), "{name}");
        }
    }
}
