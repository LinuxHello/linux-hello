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

use std::sync::Mutex;

use zbus::connection::Builder;
use zbus::{interface, Connection};

use crate::{Created, Error, Keys, Removed, Uhid};

/// Well-known bus name of the helper (ADR-0030, decision 1). It moves to `linuxhello-dbus` when the
/// Agent calls it (#533).
pub const CTAP_BUS_NAME: &str = "io.github.LinuxHello.Ctap1";
/// Object path of the helper.
pub const CTAP_OBJECT_PATH: &str = "/io/github/LinuxHello/Ctap1";
/// Interface of the helper.
pub const CTAP_INTERFACE: &str = "io.github.LinuxHello.Ctap1";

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
}

/// The object served at [`CTAP_OBJECT_PATH`].
struct Ctap {
    /// The keys that exist now.
    keys: Mutex<Box<dyn KeySet>>,
    /// Reads the text of `/etc/passwd` on each call; a stand-in in tests.
    passwd: Box<dyn Fn() -> String + Send + Sync>,
}

impl Ctap {
    /// The key set, even if an earlier call panicked while holding it: the set itself stays
    /// consistent, because every change to it is one map insert or remove.
    fn keys(&self) -> std::sync::MutexGuard<'_, Box<dyn KeySet>> {
        self.keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
        keys: Mutex::new(Box::new(keys)),
        passwd: Box::new(passwd),
    };
    builder
        .name(CTAP_BUS_NAME)
        .serve_at(CTAP_OBJECT_PATH, ctap)
        .build()
        .await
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
