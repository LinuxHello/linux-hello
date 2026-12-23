//! The presence check that asks through the prompt window (#638, a part of #175; ADR-0020, point 4;
//! ADR-0034, points 2 and 3).
//!
//! In plain words: when a website asks for a passkey, a small window must ask the person to
//! confirm. This module keeps the one request of each user that waits for that window (the
//! [`Desk`]), and the presence check [`WindowPresence`] ties the two together: the window is started
//! for the request, the request takes one gesture, and the window is stopped when the request ends,
//! however it ends (`one_request_starts_the_window_takes_one_gesture_and_stops_it`,
//! `a_cancelled_request_stops_the_window_and_takes_no_gesture`). A window that ends without an
//! answer, for example in a crash, refuses the request
//! (`a_window_that_ends_without_an_answer_refuses_the_request`).
//!
//! Every request gets a number of its own, and a gesture names that number. A gesture that comes
//! twice, late, or for another user is refused (`a_second_gesture_for_one_request_is_refused`,
//! `a_gesture_for_an_ended_request_is_refused`, `a_gesture_for_another_users_request_is_refused`).
//! The gesture is a match on the Agent's own sensor check or a PIN that the TPM has yet to accept,
//! never the window's word, and there is none for a click.
//!
//! When several passkeys fit, the request first waits for the account the person picks
//! ([`Desk::choose`]). Until then the reader stays off, no method is offered and a gesture is
//! refused (`with_several_passkeys_nothing_is_signed_before_one_is_chosen`; ADR-0020, amendment of
//! 2026-12-23).
//!
//! The PIN comes over the PIN socket, as for a sign-in, for the prompt that [`pin_target`] names. It
//! is counted in the PIN lock before the TPM is asked, and one try is all a request gets. This
//! module does not find out whether the PIN is right: it hands on the stretched PIN with its counted
//! try as a [`TypedPin`], and the back end lets the key operation decide, which saves the TPM a
//! check of its own (#690; `a_pin_answers_the_request_with_the_stretched_pin_and_its_counted_try`).
//!
//! The fingerprint reader runs while the request waits, on a thread of its own, and a match answers
//! that request (`a_fingerprint_match_answers_the_waiting_request`). It stays off when the policy
//! forbids it and when a match would open nothing, because the unlock window of ADR-0029 is closed:
//! the person is then left with the PIN (`the_reader_stays_off_while_a_match_would_open_nothing`).
//! A reader that another program holds is not taken from it (`a_reader_in_use_leaves_the_pin`). A
//! face match never counts here (ADR-0020, point 1).
//!
//! Collaborators: `crate::bus::ctap` runs one request per user and cancels it; a [`WindowUnit`]
//! starts and stops the window, in production `crate::bus::systemd::SystemdWindow`. The
//! window reads its request and the methods that can answer it, refuses it and announces a PIN over
//! the bus (`GetPasskeyRequest`, `GetPasskeyAccounts`, `ChoosePasskeyAccount`,
//! `GetPasskeyNotices`, `GetPasskeyMethods`,
//! `RefusePasskeyRequest`, `ExpectPasskeyPin`). The Agent's `main` puts the parts together (#649).

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use linuxhello_dbus::PromptId;
use zeroize::Zeroizing;

use super::{Account, Gesture, NoGesture, Presence, TypedPin};
use crate::api::ApiError;
use crate::bus::ctap::Cancel;
use crate::methods::pin::{PinInbox, PinVerifier};
use crate::orchestrator::{Cancel as Stop, Method, MethodEnd};
use crate::pinlock::service::PinLockService;
use crate::pinsocket::PinTarget;
use crate::policy::Policy;

#[cfg(test)]
mod tests;

/// How often a waiting request looks at its cancel token.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// How often a waiting request asks whether its window still runs.
const WINDOW_LOOK: Duration = Duration::from_secs(1);

/// How many touches that do not match a request allows; after them only the PIN is left.
const MAX_SCANS: u32 = 3;

/// How long the end of a request waits for the reader to be given back.
const READER_GRACE: Duration = Duration::from_secs(1);

/// Starts and stops the prompt window of one user.
pub trait WindowUnit: Send + Sync {
    /// Asks for the window of `uid`; `false` when it was refused. A window that already runs is not
    /// started again, and that is a success.
    fn start(&self, uid: u32) -> bool;

    /// Asks to end the window of `uid`. A window that is not there is not an error.
    fn stop(&self, uid: u32);

    /// Whether the window of `uid`, whose start was accepted, has ended. `true` only when that is
    /// certain; a unit that cannot tell says `false`, and the request then ends at its time limit.
    fn ended(&self, _uid: u32) -> bool {
        false
    }
}

/// What the window of a waiting request shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// The number a gesture for this request must name.
    pub request: u64,
    /// The website, as the request names it.
    pub rp_id: String,
    /// Whether the request takes a PIN.
    pub takes_pin: bool,
    /// Whether the fingerprint reader runs for the request now.
    pub scanning: bool,
    /// The accounts the person must pick one of; empty when there is nothing to pick.
    pub accounts: Vec<Account>,
    /// The place in `accounts` of the one the person picked.
    pub chosen: Option<usize>,
    /// The codes of the notices the window shows (`linuxhello_dbus::passkey_notice`).
    pub notices: Vec<&'static str>,
}

impl Waiting {
    /// Whether a gesture counts now: nothing has to be picked, or an account was picked.
    #[must_use]
    pub fn takes_gesture(&self) -> bool {
        self.accounts.is_empty() || self.chosen.is_some()
    }
}

/// How a request ended, and the place of the account the person had picked for it.
type Ended = (Result<Gesture, NoGesture>, Option<usize>);

/// One waiting request and the way to its answer.
struct Entry {
    /// What the window shows.
    waiting: Waiting,
    /// Where the answer goes; dropped with the entry.
    answer: Sender<Ended>,
}

/// The requests that wait for a window, at most one per user.
#[derive(Default)]
pub struct Desk {
    /// The request of each uid that has one.
    entries: Mutex<HashMap<u32, Entry>>,
    /// The number of the next request; never used twice while the Agent runs.
    next: AtomicU64,
    /// Held while a window is started or stopped together with its entry, so that the end of one
    /// request cannot stop the window of the next (`a_newer_request_takes_over_and_keeps_its_window`).
    turn: Mutex<()>,
}

impl Desk {
    /// The map of requests.
    fn lock(&self) -> MutexGuard<'_, HashMap<u32, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The users whose request waits: the only ones whose window the Agent listens to
    /// (`crate::promptpeer`).
    #[must_use]
    pub fn waiting_uids(&self) -> BTreeSet<u32> {
        self.lock().keys().copied().collect()
    }

    /// What the window of `uid` must show, or `None` when no request waits.
    #[must_use]
    pub fn waiting(&self, uid: u32) -> Option<Waiting> {
        self.lock().get(&uid).map(|entry| entry.waiting.clone())
    }

    /// Ends the wait of request `request` of `uid` with `answer`: a gesture the Agent has checked,
    /// or the refusal of the person. A gesture before the account is picked leaves the request
    /// waiting.
    ///
    /// # Errors
    ///
    /// [`ApiError::Denied`] when that request does not wait (any more), or does not take a gesture
    /// yet.
    pub fn answer(
        &self,
        uid: u32,
        request: u64,
        answer: Result<Gesture, NoGesture>,
    ) -> Result<(), ApiError> {
        let entry = {
            let mut entries = self.lock();
            match entries.get(&uid) {
                Some(entry)
                    if entry.waiting.request == request
                        && (answer.is_err() || entry.waiting.takes_gesture()) =>
                {
                    entries.remove(&uid)
                }
                _ => None,
            }
        };
        let entry = entry.ok_or(ApiError::Denied)?;
        entry
            .answer
            .send((answer, entry.waiting.chosen))
            .map_err(|_| ApiError::Denied)
    }

    /// Notes that the person picked the account at place `account` for request `request` of `uid`.
    /// It counts once: who picked the wrong one refuses the request.
    ///
    /// # Errors
    ///
    /// [`ApiError::Denied`] when that request does not wait (any more), or an account was picked
    /// already; [`ApiError::InvalidArgument`] when there is no such account.
    pub fn choose(&self, uid: u32, request: u64, account: usize) -> Result<(), ApiError> {
        let mut entries = self.lock();
        let waiting = match entries.get_mut(&uid) {
            Some(entry) if entry.waiting.request == request => &mut entry.waiting,
            _ => return Err(ApiError::Denied),
        };
        if waiting.chosen.is_some() {
            return Err(ApiError::Denied);
        }
        if account >= waiting.accounts.len() {
            return Err(ApiError::InvalidArgument);
        }
        waiting.chosen = Some(account);
        Ok(())
    }

    /// Whether request `request` of `uid` waits and a gesture for it counts now.
    fn takes_gesture(&self, uid: u32, request: u64) -> bool {
        self.lock()
            .get(&uid)
            .is_some_and(|e| e.waiting.request == request && e.waiting.takes_gesture())
    }

    /// Notes whether the reader runs for request `request` of `uid`; nothing when that request does
    /// not wait any more.
    fn set_scanning(&self, uid: u32, request: u64, scanning: bool) {
        if let Some(entry) = self.lock().get_mut(&uid) {
            if entry.waiting.request == request {
                entry.waiting.scanning = scanning;
            }
        }
    }

    /// Puts a request of `uid` for `rp_id` on the desk, in place of an older one, whose wait ends.
    fn put(
        &self,
        uid: u32,
        rp_id: &str,
        takes_pin: bool,
        accounts: &[Account],
        notices: &[&'static str],
    ) -> (u64, Receiver<Ended>) {
        let request = self.next.fetch_add(1, Ordering::SeqCst);
        let (answer, receiver) = channel();
        let waiting = Waiting {
            request,
            rp_id: rp_id.to_string(),
            takes_pin,
            scanning: false,
            accounts: accounts.to_vec(),
            chosen: None,
            notices: notices.to_vec(),
        };
        self.lock().insert(uid, Entry { waiting, answer });
        (request, receiver)
    }
}

/// Ends a request's stay on the desk and its window, also when its thread panics.
struct Seat<'a> {
    /// The presence check it belongs to.
    presence: &'a WindowPresence,
    /// Its user.
    uid: u32,
    /// Its number, once it is on the desk.
    request: Option<u64>,
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        let Some(request) = self.request else {
            return;
        };
        let desk = &self.presence.desk;
        let _turn = desk.turn.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut entries = desk.lock();
            match entries.get(&self.uid) {
                // A newer request has the window now.
                Some(entry) if entry.waiting.request != request => return,
                _ => entries.remove(&self.uid),
            };
        }
        self.presence.unit.stop(self.uid);
    }
}

/// The prompt a PIN for request `request` of `uid` is announced for. Its opener is the Agent's own
/// account: `ExpectPin` always names its caller there, so no user can announce a PIN for a passkey
/// request that way, not even with the right id
/// (`a_pin_announced_for_a_users_own_prompt_never_reaches_a_passkey_request`).
#[must_use]
pub fn pin_target(uid: u32, request: u64) -> PinTarget {
    PinTarget {
        opener: rustix::process::getuid().as_raw(),
        prompt: PromptId::derive("linuxhello-passkey", &uid.to_string(), &request.to_string()),
    }
}

/// What takes the PIN of a passkey request.
pub struct PinCheck {
    /// Where the PIN socket hands the PINs.
    pub inbox: Arc<PinInbox>,
    /// The per-user counter of wrong PINs, the one that sign-ins use.
    pub lock: Arc<PinLockService>,
    /// What stretches a PIN for its user.
    pub verifier: Arc<dyn PinVerifier>,
    /// The time in seconds since the Unix epoch.
    pub clock: fn() -> u64,
}

impl PinCheck {
    /// The gesture that `pin` is for `uid`, with its try reserved in the PIN lock: the TPM is asked
    /// only later, and settles it. A locked user, and a PIN that cannot be stretched, refuse the
    /// request; in the second case the try goes back.
    fn take(&self, uid: u32, pin: &[u8]) -> Result<Gesture, NoGesture> {
        let now = (self.clock)();
        let attempt = self
            .lock
            .reserve_shared(uid, now)
            .map_err(|_| NoGesture::Refused)?;
        self.verifier
            .stretched(uid, pin)
            .map(|auth| Gesture::Pin(TypedPin::new(auth, attempt, now)))
            .map_err(|_| NoGesture::Refused)
    }
}

/// Whether `policy` lets a fingerprint answer a passkey request: its context `session` lists the
/// method. A policy that could not be read allows the PIN alone
/// (`the_policy_of_the_session_decides_whether_a_fingerprint_may_answer`).
#[must_use]
pub fn fingerprint_may_answer(policy: &Policy) -> bool {
    let rule = policy.methods_for("session");
    rule.methods.iter().any(|method| method == "fingerprint")
}

/// Answers a question about a user.
pub type Ask = Arc<dyn Fn(u32) -> bool + Send + Sync>;

/// Makes the fingerprint method of a user; `None` for a user without an account name.
pub type Scanner = Arc<dyn Fn(u32) -> Option<Box<dyn Method>> + Send + Sync>;

/// What runs the fingerprint reader for a passkey request.
#[derive(Clone)]
pub struct SensorCheck {
    /// Whether the user's merged policy allows a fingerprint in the context `session`.
    allowed: Ask,
    /// Whether a match would open the user's root key now (`TpmKeys::match_opens`).
    opens: Ask,
    /// Makes the method that scans.
    scanner: Scanner,
    /// Held while a scan runs, so that a newer request starts its scan only when the older one has
    /// given the reader back (`a_newer_request_waits_until_the_reader_is_free`).
    reader: Arc<Mutex<()>>,
}

impl SensorCheck {
    /// A check that scans with `scanner` for the users that `allowed` and `opens` say yes to.
    pub fn new(allowed: Ask, opens: Ask, scanner: Scanner) -> Self {
        Self {
            allowed,
            opens,
            scanner,
            reader: Arc::default(),
        }
    }

    /// Runs the reader for request `request` of `uid` on a thread of its own. The scan ends with
    /// the returned guard.
    fn start(&self, desk: &Arc<Desk>, uid: u32, request: u64) -> Scanning {
        let stop = Stop::default();
        let (over, ended) = channel();
        let (check, desk, flag) = (self.clone(), Arc::clone(desk), stop.clone());
        std::thread::spawn(move || {
            // Dropped when the thread ends, also by a panic.
            let _over = over;
            let running = |running| desk.set_scanning(uid, request, running);
            if check.scan(uid, &flag, &running) {
                // Refused when the request has ended meanwhile.
                let _ = desk.answer(uid, request, Ok(Gesture::Match));
            }
        });
        Scanning { stop, ended }
    }

    /// Whether a finger of `uid` matched before `stop` was set. The reader is free again when this
    /// returns. `running` hears when the reader starts and when it has stopped.
    fn scan(&self, uid: u32, stop: &Stop, running: &dyn Fn(bool)) -> bool {
        if !(self.allowed)(uid) {
            return false;
        }
        let _reader = loop {
            if stop.is_cancelled() {
                return false;
            }
            match self.reader.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => std::thread::sleep(CANCEL_POLL),
            }
        };
        // Asked last, so that the answer is as fresh as it can be.
        if !(self.opens)(uid) {
            return false;
        }
        let Some(mut method) = (self.scanner)(uid) else {
            return false;
        };
        running(true);
        let _stopped = Stopped(running);
        Self::touches(&mut *method, stop)
    }

    /// Scans until a finger matches, for at most [`MAX_SCANS`] touches that do not. A reader that
    /// cannot be used ends it.
    fn touches(method: &mut dyn Method, stop: &Stop) -> bool {
        for _ in 0..MAX_SCANS {
            if stop.is_cancelled() {
                return false;
            }
            match method.run(stop) {
                MethodEnd::Success => return true,
                MethodEnd::Failure(_) => {}
                MethodEnd::Unavailable | MethodEnd::Cancelled | MethodEnd::LockedOut(_) => {
                    return false
                }
            }
        }
        false
    }
}

/// Says that the reader has stopped when it is dropped, also when the scan panics.
struct Stopped<'a>(&'a dyn Fn(bool));

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        (self.0)(false);
    }
}

/// A running scan. Dropping it stops the scan and waits at most [`READER_GRACE`] for the reader
/// (`the_reader_is_given_back_when_the_request_ends`).
struct Scanning {
    /// Tells the scan to stop.
    stop: Stop,
    /// Closed when the scan's thread has ended.
    ended: Receiver<()>,
}

impl Drop for Scanning {
    fn drop(&mut self) {
        self.stop.cancel();
        let _ = self.ended.recv_timeout(READER_GRACE);
    }
}

/// Whether a user has a PIN, so that a gesture can verify them.
pub type HasPin = Arc<dyn Fn(u32) -> bool + Send + Sync>;

/// The presence check that asks through the prompt window.
pub struct WindowPresence {
    /// The waiting requests.
    desk: Arc<Desk>,
    /// Starts and stops the window.
    unit: Arc<dyn WindowUnit>,
    /// Who has a PIN.
    has_pin: HasPin,
    /// What checks a PIN; without it a request takes none.
    pin: Option<PinCheck>,
    /// What runs the fingerprint reader; without it a request takes no match.
    sensor: Option<SensorCheck>,
}

impl WindowPresence {
    /// A presence check that keeps its requests on `desk` and shows them through `unit`.
    pub fn new(desk: Arc<Desk>, unit: Arc<dyn WindowUnit>, has_pin: HasPin) -> Self {
        Self {
            desk,
            unit,
            has_pin,
            pin: None,
            sensor: None,
        }
    }

    /// The same check, also taking a PIN.
    #[must_use]
    pub fn with_pin(self, pin: PinCheck) -> Self {
        Self {
            pin: Some(pin),
            ..self
        }
    }

    /// The same check, also taking a fingerprint match.
    #[must_use]
    pub fn with_sensor(self, sensor: SensorCheck) -> Self {
        Self {
            sensor: Some(sensor),
            ..self
        }
    }
}

impl Presence for WindowPresence {
    /// Only for a user with a PIN: it is the one gesture every machine can take
    /// (`the_key_offers_verification_only_to_a_user_with_a_pin`).
    fn can_verify(&self, uid: u32) -> bool {
        (self.has_pin)(uid)
    }

    fn ask(&self, uid: u32, rp_id: &str, cancel: &Cancel) -> Result<Gesture, NoGesture> {
        self.wait(uid, rp_id, &[], &[], cancel).0
    }

    fn ask_noting(
        &self,
        uid: u32,
        rp_id: &str,
        notices: &[&'static str],
        cancel: &Cancel,
    ) -> Result<Gesture, NoGesture> {
        self.wait(uid, rp_id, &[], notices, cancel).0
    }

    fn ask_which(
        &self,
        uid: u32,
        rp_id: &str,
        accounts: &[Account],
        cancel: &Cancel,
    ) -> Result<(Gesture, usize), NoGesture> {
        let (answer, chosen) = self.wait(uid, rp_id, accounts, &[], cancel);
        // Without a picked account there is no gesture (`Desk::answer`).
        Ok((answer?, chosen.ok_or(NoGesture::Refused)?))
    }
}

impl WindowPresence {
    /// Lets a request wait for its window, for the account the person picks from `accounts` when
    /// there are any, and then for one gesture. The window shows `notices` meanwhile.
    fn wait(
        &self,
        uid: u32,
        rp_id: &str,
        accounts: &[Account],
        notices: &[&'static str],
        cancel: &Cancel,
    ) -> Ended {
        // Declared before the turn is taken, so that it is dropped after the turn is given back, also
        // when starting the window panics (`a_unit_that_panics_leaves_no_request_waiting`).
        let mut seat = Seat {
            presence: self,
            uid,
            request: None,
        };
        let (request, receiver, pins, started) = {
            let _turn = self
                .desk
                .turn
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Looked at within the turn: a request cancelled while it waited for its turn must not
            // take the place of the one that came after it.
            if cancel.is_fired() {
                return (Err(NoGesture::Cancelled), None);
            }
            let takes_pin = self.pin.is_some();
            let (request, receiver) = self.desk.put(uid, rp_id, takes_pin, accounts, notices);
            seat.request = Some(request);
            // Before the window starts, so that no PIN it sends can come too early.
            let pins = self
                .pin
                .as_ref()
                .and_then(|pin| pin.inbox.expect_for(pin_target(uid, request)));
            (request, receiver, pins, self.unit.start(uid))
        };
        if !started {
            return (Err(NoGesture::Refused), None);
        }
        // Dropped before the seat, so the reader is free before the window goes.
        let mut _scanning = None;
        let mut taking = false;
        let mut looked = Instant::now();
        loop {
            // The reader starts at once, or as soon as the account is picked.
            if !taking && self.desk.takes_gesture(uid, request) {
                taking = true;
                _scanning = self
                    .sensor
                    .as_ref()
                    .map(|sensor| sensor.start(&self.desk, uid, request));
            }
            let answer = receiver.recv_timeout(CANCEL_POLL);
            // First, so that a gesture that comes together with the cancel is not used.
            if cancel.is_fired() {
                return (Err(NoGesture::Cancelled), None);
            }
            match answer {
                Ok(answer) => return answer,
                Err(RecvTimeoutError::Timeout) => {
                    let pin: Option<Zeroizing<Vec<u8>>> =
                        pins.as_ref().and_then(|(_, pins)| pins.try_recv().ok());
                    if let (Some(check), Some(pin)) = (&self.pin, pin) {
                        // Through the desk, so that a refusal or a cancel that came while the PIN
                        // was stretched wins over the PIN.
                        let _ = self.desk.answer(uid, request, check.take(uid, &pin));
                    } else if looked.elapsed() >= WINDOW_LOOK {
                        if self.unit.ended(uid) {
                            // Through the desk as well: an answer that came before this one counts
                            // (`an_answer_that_came_before_the_window_ended_counts`).
                            let _ = self.desk.answer(uid, request, Err(NoGesture::Refused));
                        }
                        looked = Instant::now();
                    }
                }
                // A newer request took the place.
                Err(RecvTimeoutError::Disconnected) => return (Err(NoGesture::Cancelled), None),
            }
        }
    }
}
