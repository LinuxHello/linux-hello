//! Who holds a virtual security key now: the Agent's decision, from logind's sessions, of which
//! users get a key, and the calls that make the helper hold exactly those keys (ADR-0025, decisions
//! 3, 4 and 5; #533).
//!
//! In plain words: the uhid helper `linuxhello-ctap` creates a virtual security key for a user when
//! the Agent calls `CreateKey(uid)` and removes it on `RemoveKey(uid)`; it never decides by itself.
//! The Agent asks for a key only while that user's session is *in front*: the active session on a
//! seat (the screen, keyboard and sensors that belong together), of class `user` (not the login
//! screen), not remote and not locked. Everything else gets no key: the login screen, an `ssh`
//! session, a locked screen, a session that another user's session has pushed to the back.
//!
//! [`front_users`] computes that set from logind's facts; [`VirtualKeys`] keeps the set of keys it
//! asked for and, for each new reading, removes first and creates after, so that two users never
//! hold a key at the same moment because of the order of the calls
//! (`removals_come_before_creations`). A reading that is missing or incomplete removes every key
//! ([fail closed]). Until the first reading nothing is created (`no_key_is_created_before_logind_has_been_read`),
//! and the first reading also removes the keys of every user logind lists who is not in front,
//! because a key left by an earlier Agent may still exist in the helper
//! (`the_first_reading_removes_keys_a_previous_agent_left`).
//!
//! The D-Bus side that reads logind and hears its signals is `bus::logind`; [`CtapHelper`] is the
//! helper's side. Every call has a limit, so a silent helper never holds up the Agent (finding R-20).
//!
//! C4 component: `unlockState` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))
//!
//! [fail closed]: https://github.com/LinuxHello/linux-hello-architecture/blob/main/arc42/12-glossary.md#fail-closed

use std::collections::BTreeSet;
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::Duration;

use linuxhello_dbus::{CTAP_BUS_NAME, CTAP_INTERFACE, CTAP_OBJECT_PATH};
use zbus::Connection;

/// How long the helper has to answer one call before the call counts as failed.
pub const CALL_LIMIT: Duration = Duration::from_millis(500);

/// logind's facts about one session that decide whether its user gets a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFacts {
    /// The session's user (logind's `User`).
    pub uid: u32,
    /// The id of the session's seat, empty when it has none (logind's `Seat`).
    pub seat: String,
    /// The session's class: `user`, `greeter`, `lock-screen` and others (logind's `Class`).
    pub class: String,
    /// Whether the session is the one in front on its seat (logind's `Active`).
    pub active: bool,
    /// Whether the screen locker says the session is locked (logind's `LockedHint`).
    pub locked: bool,
    /// Whether the session came in over the network (logind's `Remote`).
    pub remote: bool,
}

impl SessionFacts {
    /// Whether this session puts its user in front: a user session that is active on a seat, local,
    /// unlocked and not root's.
    #[must_use]
    pub fn is_in_front(&self) -> bool {
        self.uid != 0
            && !self.seat.is_empty()
            && self.class == "user"
            && self.active
            && !self.locked
            && !self.remote
    }
}

/// The users that should hold a key now: those with at least one session in front.
#[must_use]
pub fn front_users(sessions: &[SessionFacts]) -> BTreeSet<u32> {
    sessions
        .iter()
        .filter(|session| session.is_in_front())
        .map(|session| session.uid)
        .collect()
}

/// One complete reading of logind: who is in front, and every user with a session at all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// The users that should hold a key.
    pub front: BTreeSet<u32>,
    /// Every user logind lists, in front or not.
    pub listed: BTreeSet<u32>,
}

impl Reading {
    /// The reading of `sessions`.
    #[must_use]
    pub fn of(sessions: &[SessionFacts]) -> Self {
        Self {
            front: front_users(sessions),
            listed: sessions.iter().map(|session| session.uid).collect(),
        }
    }
}

/// A call to the helper failed: refused, not answered in time, or the bus was not there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallFailed;

/// The helper that creates and removes the users' keys.
pub trait KeyHelper: Send {
    /// Asks for the key of `uid`; `Ok` means the key exists.
    ///
    /// # Errors
    ///
    /// [`CallFailed`] when the helper refused or did not answer.
    fn create_key(&self, uid: u32) -> Result<(), CallFailed>;

    /// Asks the helper to remove the key of `uid`; `Ok` means it has none now.
    ///
    /// # Errors
    ///
    /// [`CallFailed`] when the helper did not answer.
    fn remove_key(&self, uid: u32) -> Result<(), CallFailed>;
}

/// The helper `linuxhello-ctap`, called over the system bus.
pub struct CtapHelper {
    /// The bus to call on: the system bus, or another address in a test.
    address: Option<String>,
    /// How long one call may take.
    limit: Duration,
}

impl CtapHelper {
    /// The helper of the Agent: the system bus and the limit of [`CALL_LIMIT`].
    #[must_use]
    pub fn system() -> Self {
        Self {
            address: None,
            limit: CALL_LIMIT,
        }
    }

    /// The helper on the bus at `address`, with its own `limit`, for a test with a fake helper.
    #[must_use]
    pub fn at(address: &str, limit: Duration) -> Self {
        Self {
            address: Some(address.to_string()),
            limit,
        }
    }

    /// Calls `member` with `uid` on a thread of its own, so that the limit holds even when the
    /// helper never answers; such a thread is left to end by itself.
    fn call(&self, member: &'static str, uid: u32) -> Result<(), CallFailed> {
        let address = self.address.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(futures_lite::future::block_on(call(address, member, uid)));
        });
        receiver.recv_timeout(self.limit).unwrap_or(Err(CallFailed))
    }
}

/// Connects to the system bus, or to `address`, and calls `member(uid)` on the helper.
async fn call(address: Option<String>, member: &str, uid: u32) -> Result<(), CallFailed> {
    let connection = match address {
        Some(address) => {
            zbus::connection::Builder::address(address.as_str())
                .build()
                .await
        }
        None => Connection::system().await,
    }
    .map_err(|_| CallFailed)?;
    connection
        .call_method(
            Some(CTAP_BUS_NAME),
            CTAP_OBJECT_PATH,
            Some(CTAP_INTERFACE),
            member,
            &(uid,),
        )
        .await
        .map(|_| ())
        .map_err(|_| CallFailed)
}

impl KeyHelper for CtapHelper {
    fn create_key(&self, uid: u32) -> Result<(), CallFailed> {
        self.call("CreateKey", uid)
    }

    fn remove_key(&self, uid: u32) -> Result<(), CallFailed> {
        self.call("RemoveKey", uid)
    }
}

/// The keys the Agent asked the helper for, kept equal to the users in front.
pub struct VirtualKeys<H> {
    /// The helper that holds the keys.
    helper: H,
    /// The users whose key may exist: asked for and not yet removed, or whose removal failed.
    held: BTreeSet<u32>,
    /// Whether a complete reading has been applied since the Agent started.
    read: bool,
    /// The users whose key the Agent serves CTAP2 requests for, shared with the bus (ADR-0033,
    /// decision 3).
    holders: HeldKeys,
    /// Ends a key's pending CTAP2 requests before the key is removed (ADR-0033, decision 6).
    ends: Option<Box<dyn Fn(u32) + Send>>,
}

/// Whether the Agent holds a user's virtual key, as the CTAP2 members of `Agent1` ask it
/// (ADR-0033, decision 3; #558).
pub trait KeyHolders: Send + Sync {
    /// Whether the Agent asked for the key of `uid`, it was created, and it has not been removed or
    /// marked for removal since.
    fn holds(&self, uid: u32) -> bool;
}

/// The users whose key exists and should exist: a cloneable view of [`VirtualKeys`] for the bus.
/// A key whose removal failed is held, to be removed again, but is not in this set, so no request
/// is served for it.
#[derive(Clone, Debug, Default)]
pub struct HeldKeys(Arc<Mutex<BTreeSet<u32>>>);

impl HeldKeys {
    /// Replaces the set.
    fn publish(&self, uids: BTreeSet<u32>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = uids;
    }
}

impl KeyHolders for HeldKeys {
    fn holds(&self, uid: u32) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&uid)
    }
}

impl<H: KeyHelper> VirtualKeys<H> {
    /// No key asked for yet; nothing is called until the first reading.
    pub fn new(helper: H) -> Self {
        Self {
            helper,
            held: BTreeSet::new(),
            read: false,
            holders: HeldKeys::default(),
            ends: None,
        }
    }

    /// Calls `end` with each uid whose key is about to be removed, before the call to the helper,
    /// so that the key's pending request answers `0x2D` first (ADR-0033, decision 6).
    pub fn on_removal(&mut self, end: Box<dyn Fn(u32) + Send>) {
        self.ends = Some(end);
    }

    /// The view of the keys that the bus serves requests for; it follows every reading.
    #[must_use]
    pub fn holders(&self) -> HeldKeys {
        self.holders.clone()
    }

    /// The users whose key may exist now.
    #[must_use]
    pub fn held(&self) -> &BTreeSet<u32> {
        &self.held
    }

    /// Applies a reading of logind, `None` when logind could not be read: removes every key that
    /// should not exist, then creates the missing ones. A failed create is not held, so the next
    /// reading tries again; a failed remove stays held, so the next reading removes again.
    pub fn apply(&mut self, reading: Option<&Reading>) {
        let Some(reading) = reading else {
            // Nothing is served from the moment logind cannot be read, before any removal.
            self.holders.publish(BTreeSet::new());
            let held = std::mem::take(&mut self.held);
            self.remove_all(held);
            return;
        };
        let mut gone: BTreeSet<u32> = self.held.difference(&reading.front).copied().collect();
        if !self.read {
            gone.extend(reading.listed.difference(&reading.front));
            self.read = true;
        }
        // A key that is to go is no longer served, even before (or if) its removal succeeds.
        self.holders
            .publish(self.held.intersection(&reading.front).copied().collect());
        self.remove_all(gone);
        let missing: Vec<u32> = reading.front.difference(&self.held).copied().collect();
        for uid in missing {
            if self.helper.create_key(uid).is_ok() {
                self.held.insert(uid);
            }
        }
        self.holders
            .publish(self.held.intersection(&reading.front).copied().collect());
    }

    /// Applies logind's `sessions`, `None` when they could not be read.
    pub fn refresh(&mut self, sessions: Option<Vec<SessionFacts>>) {
        let reading = sessions.map(|sessions| Reading::of(&sessions));
        self.apply(reading.as_ref());
    }

    /// Removes the key of each of `uids`; one whose removal fails is held, to be removed again.
    fn remove_all(&mut self, uids: BTreeSet<u32>) {
        for uid in uids {
            if let Some(end) = &self.ends {
                end(uid);
            }
            if self.helper.remove_key(uid).is_ok() {
                self.held.remove(&uid);
            } else {
                self.held.insert(uid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// One call the fake helper received.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Call {
        Create(u32),
        Remove(u32),
        /// The removal hook ended the key's pending requests.
        End(u32),
    }

    /// A helper that records its calls and fails the ones it is told to.
    #[derive(Clone, Default)]
    struct Fake {
        calls: Arc<Mutex<Vec<Call>>>,
        failing: Arc<Mutex<BTreeSet<u32>>>,
    }

    impl Fake {
        fn calls(&self) -> Vec<Call> {
            std::mem::take(&mut *self.calls.lock().unwrap())
        }
        /// A removal hook that records into the same log as the helper's calls.
        fn ender(&self) -> Box<dyn Fn(u32) + Send> {
            let calls = Arc::clone(&self.calls);
            Box::new(move |uid| calls.lock().unwrap().push(Call::End(uid)))
        }
        fn fail(&self, uid: u32, fail: bool) {
            let mut failing = self.failing.lock().unwrap();
            if fail {
                failing.insert(uid);
            } else {
                failing.remove(&uid);
            }
        }
        fn answer(&self, call: Call, uid: u32) -> Result<(), CallFailed> {
            self.calls.lock().unwrap().push(call);
            if self.failing.lock().unwrap().contains(&uid) {
                Err(CallFailed)
            } else {
                Ok(())
            }
        }
    }

    impl KeyHelper for Fake {
        fn create_key(&self, uid: u32) -> Result<(), CallFailed> {
            self.answer(Call::Create(uid), uid)
        }
        fn remove_key(&self, uid: u32) -> Result<(), CallFailed> {
            self.answer(Call::Remove(uid), uid)
        }
    }

    /// A session of `uid` that is in front.
    fn front(uid: u32) -> SessionFacts {
        SessionFacts {
            uid,
            seat: "seat0".to_string(),
            class: "user".to_string(),
            active: true,
            locked: false,
            remote: false,
        }
    }

    /// A session of `uid` on the seat that is not in front.
    fn back(uid: u32) -> SessionFacts {
        SessionFacts {
            active: false,
            ..front(uid)
        }
    }

    fn front_on(uid: u32, seat: &str) -> SessionFacts {
        SessionFacts {
            seat: seat.to_string(),
            ..front(uid)
        }
    }

    fn set(uids: &[u32]) -> BTreeSet<u32> {
        uids.iter().copied().collect()
    }

    #[test]
    fn only_an_active_unlocked_local_user_session_on_a_seat_is_in_front() {
        assert!(front(1000).is_in_front());
        let rows = [
            (
                "greeter",
                SessionFacts {
                    class: "greeter".to_string(),
                    ..front(1000)
                },
            ),
            (
                "lock screen",
                SessionFacts {
                    class: "lock-screen".to_string(),
                    ..front(1000)
                },
            ),
            (
                "no seat",
                SessionFacts {
                    seat: String::new(),
                    ..front(1000)
                },
            ),
            (
                "remote",
                SessionFacts {
                    remote: true,
                    ..front(1000)
                },
            ),
            (
                "locked",
                SessionFacts {
                    locked: true,
                    ..front(1000)
                },
            ),
            ("inactive", back(1000)),
            ("root", front(0)),
        ];
        for (name, session) in rows {
            assert!(!session.is_in_front(), "{name}");
            assert!(front_users(&[session]).is_empty(), "{name}");
        }
    }

    #[test]
    fn a_user_with_two_sessions_has_one_key() {
        let sessions = [front(1000), front(1000), back(1001)];
        assert_eq!(front_users(&sessions), set(&[1000]));
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.refresh(Some(sessions.to_vec()));
        keys.refresh(Some(sessions.to_vec()));
        let creates = fake
            .calls()
            .into_iter()
            .filter(|call| matches!(call, Call::Create(_)))
            .count();
        assert_eq!(creates, 1, "a held key is not asked for again");
        assert_eq!(keys.held(), &set(&[1000]));
    }

    #[test]
    fn an_unknown_logind_removes_every_key() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.refresh(Some(vec![front(1000)]));
        fake.calls();
        keys.refresh(None);
        assert_eq!(fake.calls(), vec![Call::Remove(1000)]);
        assert!(keys.held().is_empty());
    }

    #[test]
    fn held_keys_follow_what_virtual_keys_holds() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        let holders = keys.holders();
        assert!(!holders.holds(1000), "nothing before the first reading");
        fake.fail(1001, true);
        keys.refresh(Some(vec![front(1000), front_on(1001, "seat1")]));
        assert!(holders.holds(1000), "a created key is served");
        assert!(!holders.holds(1001), "a failed create is not served");
        // 1000 goes to the back and its removal fails: still held, to be removed again, but no
        // longer served.
        fake.fail(1000, true);
        keys.refresh(Some(vec![back(1000)]));
        assert_eq!(keys.held(), &set(&[1000]));
        assert!(
            !holders.holds(1000),
            "a key that should be gone is not served"
        );
        fake.fail(1000, false);
        keys.refresh(Some(vec![front(1000)]));
        assert!(holders.holds(1000));
        keys.refresh(None);
        assert!(!holders.holds(1000), "logind unreadable: nothing is served");
    }

    #[test]
    fn removals_come_before_creations() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.refresh(Some(vec![front(1000), back(1001)]));
        fake.calls();
        // The other user comes to the front: the first key goes before the second exists.
        keys.refresh(Some(vec![back(1000), front(1001)]));
        assert_eq!(fake.calls(), vec![Call::Remove(1000), Call::Create(1001)]);
        assert_eq!(keys.held(), &set(&[1001]));
    }

    #[test]
    fn a_failed_create_is_tried_again() {
        let fake = Fake::default();
        fake.fail(1000, true);
        let mut keys = VirtualKeys::new(fake.clone());
        keys.refresh(Some(vec![front(1000)]));
        assert!(keys.held().is_empty(), "a failed create holds nothing");
        fake.calls();
        fake.fail(1000, false);
        keys.refresh(Some(vec![front(1000)]));
        assert_eq!(fake.calls(), vec![Call::Create(1000)]);
        assert_eq!(keys.held(), &set(&[1000]));
    }

    #[test]
    fn a_failed_remove_is_tried_again() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.refresh(Some(vec![front(1000)]));
        fake.calls();
        fake.fail(1000, true);
        keys.refresh(Some(vec![back(1000)]));
        assert_eq!(keys.held(), &set(&[1000]), "the key may still exist");
        fake.fail(1000, false);
        keys.refresh(Some(vec![back(1000)]));
        assert_eq!(fake.calls(), vec![Call::Remove(1000), Call::Remove(1000)]);
        assert!(keys.held().is_empty());
    }

    #[test]
    fn no_key_is_created_before_logind_has_been_read() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        assert!(fake.calls().is_empty(), "new calls nothing");
        keys.refresh(None);
        assert!(
            fake.calls().is_empty(),
            "an unknown first reading creates nothing"
        );
        assert!(keys.held().is_empty());
    }

    #[test]
    fn the_first_reading_removes_keys_a_previous_agent_left() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.refresh(Some(vec![back(1000), front(1001), back(1002)]));
        assert_eq!(
            fake.calls(),
            vec![Call::Remove(1000), Call::Remove(1002), Call::Create(1001)]
        );
        // Later readings remove only what this Agent holds.
        keys.refresh(Some(vec![back(1000), front(1001), back(1002)]));
        assert!(fake.calls().is_empty());
    }

    #[test]
    fn a_removed_keys_requests_end_before_remove_key() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.on_removal(fake.ender());
        keys.refresh(Some(vec![front(1000), back(1001)]));
        fake.calls();
        keys.refresh(Some(vec![back(1000), front(1001)]));
        assert_eq!(
            fake.calls(),
            vec![Call::End(1000), Call::Remove(1000), Call::Create(1001)]
        );
        // logind cannot be read: the same order for every key.
        keys.refresh(None);
        assert_eq!(fake.calls(), vec![Call::End(1001), Call::Remove(1001)]);
    }

    #[test]
    fn a_key_that_stays_in_front_is_not_ended() {
        let fake = Fake::default();
        let mut keys = VirtualKeys::new(fake.clone());
        keys.on_removal(fake.ender());
        keys.refresh(Some(vec![front(1000)]));
        fake.calls();
        keys.refresh(Some(vec![front(1000)]));
        assert!(fake.calls().is_empty());
    }
}
