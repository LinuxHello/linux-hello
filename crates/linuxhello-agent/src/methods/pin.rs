//! The PIN method: waits for the PIN of the user who signs in, checks the PIN lock, asks the
//! verifier, and counts the answer (ADR-0023 amendment 2026-11-19 second part, ADR-0021).
//!
//! In plain words: the PIN does not travel through this module's caller. It arrives on the Agent's
//! PIN socket, from the process that announced it with `ExpectPin`; the socket hands it to the
//! [`PinInbox`], which gives it to the PIN method that is waiting on the prompt the PIN was
//! announced for. The method then:
//!
//! The method is registered in the inbox from the moment it is made, so that a PIN sent right after
//! the call that started the authentication is kept for it and not lost.
//!
//! 1. asks the PIN lock whether the user may try (a locked user is refused *before* the PIN
//!    reaches the verifier, so a locked user cannot be used to guess),
//! 2. asks the [`PinVerifier`], which stretches the PIN and checks it against the TPM,
//! 3. counts a wrong PIN in the lock, and ends the attempt: a success, a failure, or locked out.
//!
//! The verifier is a trait because the TPM side is not built yet: until it is, the Agent has a
//! verifier that says it is unavailable, and the PIN method is never offered. A PIN is only ever
//! held in [`Zeroizing`] buffers, and the method never logs it.
//!
//! C4 component: `methodOrch` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use linuxhello_dbus::{AuthMethod, PromptReason};
use linuxhello_tpm_provider::wire::Auth;
use zeroize::Zeroizing;

use crate::orchestrator::{Cancel, Method, MethodEnd};
use crate::pinlock::service::PinLockService;
use crate::pinlock::PinLockError;
use crate::pinsocket::PinTarget;

/// How often a waiting method looks at the cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(100);

/// Why a PIN could not be checked at all (as opposed to being wrong).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyError;

/// Checks a PIN. The real one stretches it and asks the TPM; none exists yet.
pub trait PinVerifier: Send + Sync {
    /// Whether PINs can be checked at all now (the TPM is there and the user has a PIN).
    fn available(&self, uid: u32) -> bool;

    /// Whether `pin` is the PIN of `uid`.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] when it could not be checked; that is neither right nor wrong.
    fn verify(&self, uid: u32, pin: &[u8]) -> Result<bool, VerifyError>;

    /// [`PinVerifier::verify`], and when the PIN is right and `opens_window` is set, also opens the
    /// user's unlock window (ADR-0029): a fingerprint or face match may then open the user's root key
    /// until the session locks. The answer is the PIN's alone: a window that could not be opened does
    /// not fail a right PIN (`a_failed_window_write_still_accepts_the_pin`). A verifier without unlock
    /// windows only checks the PIN.
    ///
    /// # Errors
    ///
    /// As [`PinVerifier::verify`].
    fn verify_and_open(
        &self,
        uid: u32,
        pin: &[u8],
        opens_window: bool,
    ) -> Result<bool, VerifyError> {
        let _ = opens_window;
        self.verify(uid, pin)
    }

    /// What `pin` becomes when it is stretched for `uid`: the authorisation of that user's root key
    /// if the PIN is right. For a passkey request, whose key needs it (#640). **It says nothing about
    /// whether the PIN is right**: only the TPM does, when the value is used (#690). It never opens
    /// the unlock window (`a_passkey_pin_does_not_open_the_unlock_window`). A verifier that keeps no
    /// such value cannot do this.
    ///
    /// # Errors
    ///
    /// [`VerifyError`] when there is no value: the user has no PIN, or `pin` cannot be one.
    fn stretched(&self, uid: u32, pin: &[u8]) -> Result<Auth, VerifyError> {
        let _ = (uid, pin);
        Err(VerifyError)
    }
}

/// The prompt contexts in which a right PIN opens the user's unlock window: the login screen and the
/// lock screen, where the person sits at the machine. A PIN for `sudo` or inside a session does not,
/// since it may come from a remote shell (`a_right_pin_for_sudo_does_not_open_the_window`).
pub const CONTEXTS_THAT_OPEN_THE_WINDOW: [&str; 2] = ["login", "unlock"];

/// Whether a right PIN in `context` opens the user's unlock window.
pub fn opens_window(context: &str) -> bool {
    CONTEXTS_THAT_OPEN_THE_WINDOW.contains(&context)
}

/// Whether a user's PIN key is still in the TPM, for the status (`tpm-cleared`).
pub trait KeyProbe: Send + Sync {
    /// `Some(false)` when the user has a PIN record but the TPM does not hold the key (it was
    /// cleared or replaced, or the record is damaged); `Some(true)` when it does; `None` when there
    /// is no record, or the TPM cannot be asked (nothing is claimed then).
    fn key_loads(&self, uid: u32) -> Option<bool>;

    /// When the PIN of `uid` was last set or changed, in seconds since the Unix epoch, for the
    /// expiry codes of the status (ADR-0021, amendment of 2026-11-21). `None` when the user has no
    /// record or it cannot be trusted: then no expiry is reported.
    fn pin_changed_at(&self, _uid: u32) -> Option<u64> {
        None
    }

    /// Whether `uid` has a PIN record, and when it was set, for `GetPinState` (ADR-0027, point 1).
    /// The default reads [`KeyProbe::pin_changed_at`] and cannot tell a damaged record from none.
    fn pin_record(&self, uid: u32) -> PinRecordState {
        self.pin_changed_at(uid)
            .map_or(PinRecordState::Absent, PinRecordState::Set)
    }
}

/// Seconds since the first call, from the monotonic clock: a change of the wall clock neither
/// keeps an answer for ever nor drops it early.
fn monotonic_seconds() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

/// How long an answer of [`KeyProbe::key_loads`] is kept, in seconds.
pub const KEY_PROBE_WINDOW_SECS: u64 = 10;

/// How many users' answers [`CachedKeyProbe`] keeps; when the table is full it starts again.
pub const KEY_PROBE_MAX_USERS: usize = 256;

/// A [`KeyProbe`] that asks the real one at most once per [`KEY_PROBE_WINDOW_SECS`] for each user,
/// and remembers "cannot ask" too. `GetStatus` asks the TPM provider (a limit of 15 s) while the
/// Agent's interface is locked, and any local user may call it in a loop: with this, a slow or
/// hung provider costs one wait per window and user, not one per call
/// (`a_status_call_storm_asks_the_tpm_once_per_window`, review finding R-20, #362). The cost is
/// that `tpm-cleared` can show up to a window late.
pub struct CachedKeyProbe<P> {
    /// The probe that asks the TPM.
    inner: P,
    /// The time in seconds from a monotonic clock; replaced in tests.
    clock: fn() -> u64,
    /// The last answer for each user and when it was got.
    answers: Mutex<HashMap<u32, (u64, Option<bool>)>>,
}

impl<P: KeyProbe> CachedKeyProbe<P> {
    /// A cache over `inner` that reads the time from the system clock.
    pub fn new(inner: P) -> Self {
        Self::with_clock(inner, monotonic_seconds)
    }

    /// A cache over `inner` with its own clock.
    fn with_clock(inner: P, clock: fn() -> u64) -> Self {
        Self {
            inner,
            clock,
            answers: Mutex::new(HashMap::new()),
        }
    }

    /// How many users have an answer in the cache.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl<P: KeyProbe> KeyProbe for CachedKeyProbe<P> {
    fn key_loads(&self, uid: u32) -> Option<bool> {
        let now = (self.clock)();
        {
            let answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((at, answer)) = answers.get(&uid) {
                if now.saturating_sub(*at) < KEY_PROBE_WINDOW_SECS {
                    return *answer;
                }
            }
        }
        // Asked without the lock, so one slow answer does not hold up other users' reads.
        let answer = self.inner.key_loads(uid);
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        if answers.len() >= KEY_PROBE_MAX_USERS && !answers.contains_key(&uid) {
            answers.clear();
        }
        answers.insert(uid, (now, answer));
        answer
    }

    fn pin_changed_at(&self, uid: u32) -> Option<u64> {
        self.inner.pin_changed_at(uid)
    }

    fn pin_record(&self, uid: u32) -> PinRecordState {
        self.inner.pin_record(uid)
    }
}

impl<T: KeyProbe + ?Sized> KeyProbe for Arc<T> {
    fn key_loads(&self, uid: u32) -> Option<bool> {
        (**self).key_loads(uid)
    }

    fn pin_changed_at(&self, uid: u32) -> Option<u64> {
        (**self).pin_changed_at(uid)
    }

    fn pin_record(&self, uid: u32) -> PinRecordState {
        (**self).pin_record(uid)
    }
}

/// What the Agent knows about a user's PIN record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinRecordState {
    /// The user has no PIN record.
    Absent,
    /// The user has a record; the PIN was set or last changed at this time, in seconds since the
    /// Unix epoch.
    Set(u64),
    /// A record exists but cannot be read or trusted.
    Damaged,
}

/// A verifier that offers the PIN only while the TPM still holds the user's key. After the TPM was
/// cleared or replaced a PIN cannot work, and the status says so (`tpm-cleared`); asking for it
/// anyway would leave the person to guess why the right PIN fails (#336). With the PIN not offered
/// the sign-in runs the other methods, or, with none, Linux Hello is unavailable and the account
/// password follows (ADR-0023). It asks the same probe as the status, so both say the same thing
/// (`a_user_whose_key_the_tpm_no_longer_holds_is_not_offered_the_pin`). A probe that cannot ask
/// the TPM takes nothing away (`a_tpm_that_cannot_be_asked_does_not_take_the_pin_away`).
pub struct KeyAwareVerifier {
    /// The verifier that checks PINs and knows who has one.
    inner: Arc<dyn PinVerifier>,
    /// What says whether the TPM still holds a user's key.
    probe: Arc<dyn KeyProbe>,
}

impl KeyAwareVerifier {
    /// `inner`, offered only while `probe` does not say the key is gone.
    pub fn new(inner: Arc<dyn PinVerifier>, probe: Arc<dyn KeyProbe>) -> Self {
        Self { inner, probe }
    }
}

impl PinVerifier for KeyAwareVerifier {
    fn available(&self, uid: u32) -> bool {
        self.inner.available(uid) && self.probe.key_loads(uid) != Some(false)
    }

    fn verify(&self, uid: u32, pin: &[u8]) -> Result<bool, VerifyError> {
        self.inner.verify(uid, pin)
    }

    fn verify_and_open(
        &self,
        uid: u32,
        pin: &[u8],
        opens_window: bool,
    ) -> Result<bool, VerifyError> {
        self.inner.verify_and_open(uid, pin, opens_window)
    }

    fn stretched(&self, uid: u32, pin: &[u8]) -> Result<Auth, VerifyError> {
        self.inner.stretched(uid, pin)
    }
}

/// The verifier of an Agent that has no way to check a PIN yet: always unavailable.
pub struct NoVerifier;

impl PinVerifier for NoVerifier {
    fn available(&self, _uid: u32) -> bool {
        false
    }

    fn verify(&self, _uid: u32, _pin: &[u8]) -> Result<bool, VerifyError> {
        Err(VerifyError)
    }
}

/// One wait: where its PIN goes, and the number of the registration that made it, so that a wait
/// that ends can tell its own entry from a newer one.
type Slot = (u64, Sender<Zeroizing<Vec<u8>>>);

/// Where the PIN socket hands a PIN to the method that waits for it: by the prompt the PIN was
/// announced for, never by the user it is for. A PIN typed at one prompt can therefore not be taken
/// by a job on another prompt of the same user (P-46, review finding R-01, #344); there is no
/// function that delivers or waits by user (`the_inbox_has_no_wait_by_user`).
#[derive(Default)]
pub struct PinInbox {
    /// The methods that are waiting, by prompt.
    waiting: Mutex<HashMap<PinTarget, Slot>>,
    /// The number of the next registration.
    next: AtomicU64,
}

impl PinInbox {
    /// Hands `pin` to the wait of the prompt `target` and to nobody else, a job of the same user
    /// on another prompt included (`a_pin_goes_only_to_the_wait_of_its_prompt`, P-46). Returns
    /// whether that prompt has a wait; if not, the PIN is dropped (and wiped) here.
    pub fn deliver_to(&self, target: &PinTarget, pin: Zeroizing<Vec<u8>>) -> bool {
        let sender = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(target)
            .map(|(_, sender)| sender.clone());
        sender.is_some_and(|sender| sender.send(pin).is_ok())
    }

    /// Registers a wait for the prompt `target`, which never replaces another: `None` when that
    /// prompt already has a wait, which then keeps its PIN
    /// (`a_second_wait_for_a_prompt_is_refused_and_the_first_keeps_its_pin`, P-46). The
    /// registration ends with the returned guard.
    pub(crate) fn expect_for(
        self: &Arc<Self>,
        target: PinTarget,
    ) -> Option<(Waiting, Receiver<Zeroizing<Vec<u8>>>)> {
        let (sender, receiver) = channel();
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            if waiting.contains_key(&target) {
                return None;
            }
            waiting.insert(target.clone(), (number, sender));
        }
        Some((
            Waiting {
                inbox: Arc::clone(self),
                target,
                number,
            },
            receiver,
        ))
    }
}

/// A registration in the inbox; dropping it removes it, and only it.
pub(crate) struct Waiting {
    /// The inbox it is in.
    inbox: Arc<PinInbox>,
    /// The prompt the wait is for.
    target: PinTarget,
    /// The number of this registration.
    number: u64,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut waiting = self
            .inbox
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Only this registration's own entry goes; the prompt can be waited for again afterwards.
        if waiting
            .get(&self.target)
            .is_some_and(|(number, _)| *number == self.number)
        {
            waiting.remove(&self.target);
        }
    }
}

/// The PIN method for one user.
pub struct PinMethod {
    /// The user being authenticated.
    subject: u32,
    /// The registration in the inbox, which lasts as long as the method does.
    _registration: Waiting,
    /// Where the PIN for this method arrives.
    receiver: Receiver<Zeroizing<Vec<u8>>>,
    /// The per-user counter of wrong PINs.
    lock: Arc<PinLockService>,
    /// What decides whether a PIN is right.
    verifier: Arc<dyn PinVerifier>,
    /// The time in seconds since the Unix epoch.
    clock: fn() -> u64,
    /// Whether a right PIN opens the user's unlock window: only at the login and the lock screen
    /// ([`opens_window`]).
    opens_window: bool,
}

impl PinMethod {
    /// The method for `subject` on the prompt `target`. It starts waiting for a PIN at once, not
    /// when it runs: a client may send the PIN as soon as its call to start the authentication has
    /// returned, which is before the orchestrator has started this method on its thread. It is
    /// registered for that prompt, so that only a PIN announced for it arrives, and it never takes
    /// the place of another wait. The registration ends when the method is dropped. `None` when
    /// the prompt already has a wait (P-46).
    pub fn for_prompt(
        subject: u32,
        target: PinTarget,
        inbox: &Arc<PinInbox>,
        lock: Arc<PinLockService>,
        verifier: Arc<dyn PinVerifier>,
        clock: fn() -> u64,
    ) -> Option<Self> {
        let (registration, receiver) = inbox.expect_for(target)?;
        Some(Self {
            subject,
            _registration: registration,
            receiver,
            lock,
            verifier,
            clock,
            opens_window: false,
        })
    }

    /// The same method, opening the user's unlock window with a right PIN when `opens` is set: for a
    /// prompt whose context is the login or the lock screen ([`opens_window`]).
    #[must_use]
    pub fn opening_the_window(self, opens: bool) -> Self {
        Self {
            opens_window: opens,
            ..self
        }
    }

    /// What a PIN that arrived comes to. The try is reserved before the verifier, and so the TPM,
    /// is asked: the tries that run at once are already counted (R-02, #345).
    fn judge(&self, pin: &Zeroizing<Vec<u8>>) -> MethodEnd {
        let now = (self.clock)();
        let attempt = match self.lock.reserve(self.subject, now) {
            Ok(attempt) => attempt,
            Err(PinLockError::Locked { retry_after_secs }) => {
                return MethodEnd::LockedOut(u32::try_from(retry_after_secs).unwrap_or(u32::MAX));
            }
            // No answer, not a wrong PIN: the user's tries are all running, or the file is untrusted.
            Err(PinLockError::BadRecords | PinLockError::Busy) => return MethodEnd::Unavailable,
        };
        match self
            .verifier
            .verify_and_open(self.subject, pin, self.opens_window)
        {
            Ok(true) => match attempt.succeeded() {
                Ok(()) => MethodEnd::Success,
                Err(_) => MethodEnd::Unavailable,
            },
            Ok(false) => match attempt.failed(now) {
                Ok(0) => MethodEnd::Failure(PromptReason::NotRecognised),
                Ok(seconds) => MethodEnd::LockedOut(u32::try_from(seconds).unwrap_or(u32::MAX)),
                Err(_) => MethodEnd::Unavailable,
            },
            // The TPM could not be asked: the try goes back when `attempt` is dropped.
            Err(VerifyError) => MethodEnd::Unavailable,
        }
    }
}

impl Method for PinMethod {
    fn kind(&self) -> AuthMethod {
        AuthMethod::Pin
    }

    fn available(&self) -> bool {
        self.verifier.available(self.subject)
    }

    fn run(&mut self, cancel: &Cancel) -> MethodEnd {
        loop {
            if cancel.is_cancelled() {
                return MethodEnd::Cancelled;
            }
            match self.receiver.recv_timeout(CANCEL_POLL) {
                Ok(pin) => return self.judge(&pin),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return MethodEnd::Unavailable,
            }
        }
    }
}

pub mod enrol;
pub mod tpm;

#[cfg(test)]
mod tests;
