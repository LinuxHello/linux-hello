//! The Agent's handle on the PIN lock: one counter for the whole machine, built from the policy
//! at start-up, restored from the lockout file, and saved after every change without making a
//! caller wait for the disk.
//!
//! The counter and the file are in [`super`] and [`super::store`]; this module is what the Agent
//! holds. When systemd stops the Agent, [`PinLockService::stop`] saves the count that is still
//! pending before the process exits. Nothing calls [`PinLockService::record_failure`] or
//! [`PinLockService::record_pin_success`] in production yet: the PIN verifier that decides a PIN
//! is wrong or right needs the TPM and does not exist. `GetStatus` reads [`PinLockService::status_of`].
//!
//! Fail closed (invariant 3): a lockout file that exists but cannot be trusted makes the whole
//! service [`LockStatus::Untrusted`]: every attempt is refused with
//! [`PinLockError::BadRecords`], and the file is never replaced by an empty counter
//! (`a_file_that_cannot_be_trusted_refuses_every_attempt_of_the_service`).
//!
//! The limits are the machine's: one set for every user, from the admin layers and the defaults
//! ([`Limits::from_policy`]). A stricter limit in a user's own layer is not honoured yet.
//!
//! C4 component: `pinManager` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::io;
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

use super::store::PinLockFile;
use super::{PinLock, PinLockError};
use crate::policy::Policy;

/// The longest a lockout can be: 24 hours. The policy has no key for it.
pub const MAX_LOCKOUT_SECS: u64 = 24 * 3600;

/// The time of the lockout, in whole seconds since the Unix epoch: the wall clock read once when
/// the Agent first asks, then advanced by the kernel's boot clock, which counts suspend and does
/// not follow a change of the wall clock. Setting the system clock forward while the Agent runs
/// does not end a lockout (`a_change_of_the_wall_clock_does_not_move_the_lockout_time`, review
/// finding R-22, #364). The lockout file keeps these times, so they mean the same after a restart;
/// a clock set while the Agent is down is not seen, which only the TPM's own limit answers.
pub fn wall_clock_seconds() -> u64 {
    static ANCHOR: std::sync::OnceLock<LockClock> = std::sync::OnceLock::new();
    ANCHOR
        .get_or_init(|| LockClock {
            wall: system_clock_seconds(),
            boot: boot_clock_seconds(),
        })
        .now(boot_clock_seconds())
}

/// A wall-clock reading and the boot-clock reading made at the same moment.
#[derive(Clone, Copy, Debug)]
struct LockClock {
    /// Seconds since the Unix epoch by the system clock when the anchor was made.
    wall: u64,
    /// Seconds of the boot clock at that moment.
    boot: u64,
}

impl LockClock {
    /// The time when the boot clock reads `boot_now`: the anchor's wall time plus what the boot
    /// clock has counted since. It does not read the system clock.
    fn now(&self, boot_now: u64) -> u64 {
        self.wall + boot_now.saturating_sub(self.boot)
    }
}

/// The system clock in whole seconds since the Unix epoch; zero if it is before it.
fn system_clock_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The kernel's boot clock in whole seconds: it runs while the machine sleeps and nobody can set it.
fn boot_clock_seconds() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    u64::try_from(now.tv_sec).unwrap_or(0)
}

/// The limits a [`PinLock`] is built with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Wrong PINs that start a lockout.
    pub max_attempts: u32,
    /// The length of the first lockout, in seconds.
    pub lockout_secs: u64,
    /// The longest a lockout can be, in seconds.
    pub max_lockout_secs: u64,
}

impl Limits {
    /// The limits of `policy`: `pin.lockout_attempts`, `pin.lockout_minutes` in seconds, and
    /// [`MAX_LOCKOUT_SECS`]. Pass the policy of the admin layers alone: the lock has one set of
    /// limits for every user, and a user's own layer must not change it for the others.
    pub fn from_policy(policy: &Policy) -> Self {
        let rules = policy.pin_rules();
        Self {
            max_attempts: rules.lockout_attempts,
            lockout_secs: u64::from(rules.lockout_minutes) * 60,
            max_lockout_secs: MAX_LOCKOUT_SECS,
        }
    }
}

/// How the TPM's own dictionary-attack limit lowered the Agent's limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TpmCap {
    /// Wrong tries after which the TPM locks every key, for every user.
    pub tpm_tries: u32,
    /// Wrong PINs the Agent allows instead of what the policy asks.
    pub allowed: u32,
}

impl Limits {
    /// These limits, with `max_attempts` lowered to half of `tpm_tries` when the policy asks for
    /// more. The TPM counts wrong tries of every user together and locks all of them at its own
    /// limit; keeping the Agent's limit at half of it lets the Agent's per-user lockout act first
    /// (`the_agents_limit_stays_below_the_tpms`). Returns the cap when it changed anything.
    pub fn capped_by_tpm(self, tpm_tries: u32) -> (Self, Option<TpmCap>) {
        let allowed = (tpm_tries / 2).max(1);
        if self.max_attempts <= allowed {
            return (self, None);
        }
        (
            Self {
                max_attempts: allowed,
                ..self
            },
            Some(TpmCap { tpm_tries, allowed }),
        )
    }
}

/// What the lock says about one user at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockStatus {
    /// The user may try a PIN.
    Unlocked,
    /// The user is locked for this many more seconds.
    LockedFor(u64),
    /// The lockout file cannot be trusted: nobody may try a PIN.
    Untrusted,
}

/// The state of the service: a counter that can be trusted, or a file that cannot.
enum State {
    /// The counter, restored from the file or fresh.
    Trusted(PinLock),
    /// The file exists and cannot be trusted.
    Untrusted,
}

/// What the writer thread waits on: the newest counter to save, and whether to stop.
#[derive(Default)]
struct Slot {
    /// The counter to save next; a newer one replaces an older one that was not written yet.
    pending: Option<PinLock>,
    /// The service is dropped: write what is pending and stop.
    closing: bool,
}

/// A way of saving a counter; the file in production, something slower in a test.
type Saver = Box<dyn Fn(&PinLock) -> io::Result<()> + Send>;

/// The Agent's PIN lock.
pub struct PinLockService {
    /// The counter or the refusal.
    state: Mutex<State>,
    /// The counter waiting to be saved, shared with the writer thread.
    slot: Arc<(Mutex<Slot>, Condvar)>,
    /// The writer thread; joined by [`PinLockService::stop`] and on drop, so that nothing pending
    /// is lost.
    writer: Mutex<Option<JoinHandle<()>>>,
    /// Set when the TPM's limit lowered the Agent's, at start or later
    /// ([`PinLockService::apply_tpm_limit`]).
    tpm_cap: Mutex<Option<TpmCap>>,
    /// Whether the TPM's limit was read when the service started.
    tpm_limit_known: bool,
}

impl PinLockService {
    /// Restores the lock from `file` with `limits`. A missing file is a first start; a file that
    /// cannot be trusted makes the service [`LockStatus::Untrusted`] and is left as it is.
    pub fn start(file: PinLockFile, limits: Limits) -> Self {
        let state = match file.load(
            limits.max_attempts,
            limits.lockout_secs,
            limits.max_lockout_secs,
            wall_clock_seconds(),
        ) {
            Ok(lock) => State::Trusted(lock),
            Err(_) => {
                eprintln!(
                    "linuxhello-agent: the PIN lockout file cannot be trusted; PIN attempts are refused"
                );
                State::Untrusted
            }
        };
        Self::with_saver(state, Box::new(move |lock| file.save(lock)))
    }

    /// The service with its own way of saving, for tests.
    fn with_saver(state: State, saver: Saver) -> Self {
        let slot: Arc<(Mutex<Slot>, Condvar)> = Arc::default();
        let shared = Arc::clone(&slot);
        let writer = std::thread::spawn(move || write_until_closed(&shared, &saver));
        Self {
            state: Mutex::new(state),
            slot,
            writer: Mutex::new(Some(writer)),
            tpm_cap: Mutex::new(None),
            tpm_limit_known: false,
        }
    }

    /// Like [`Self::start`], with the limit lowered when the TPM locks sooner than the policy
    /// expects: `tpm_tries` is what the TPM reports, `None` when it could not be asked.
    pub fn start_capped(file: PinLockFile, limits: Limits, tpm_tries: Option<u32>) -> Self {
        let (limits, cap) = tpm_tries.map_or((limits, None), |tries| limits.capped_by_tpm(tries));
        let mut service = Self::start(file, limits);
        *service
            .tpm_cap
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cap;
        service.tpm_limit_known = tpm_tries.is_some();
        service
    }

    /// Whether the TPM's limit was known when the service started; when it was not, the Agent asks
    /// again later ([`PinLockService::apply_tpm_limit`]).
    pub fn tpm_limit_known(&self) -> bool {
        self.tpm_limit_known
    }

    /// The cap the TPM's limit put on the Agent's, if it did.
    pub fn tpm_cap(&self) -> Option<TpmCap> {
        *self.tpm_cap.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The TPM's limit became known after the Agent started (the provider was not up yet at boot, so
    /// the first question went unanswered): lowers the Agent's limit to half of it, as at start,
    /// and locks the users whose count has reached it. A limit that is not lower changes nothing
    /// (`a_tpm_limit_that_arrives_later_still_caps_the_agents`, R-02, #345).
    pub fn apply_tpm_limit(&self, tpm_tries: u32, now: u64) {
        let mut state = self.state();
        let State::Trusted(lock) = &mut *state else {
            return;
        };
        let allowed = (tpm_tries / 2).max(1);
        if allowed >= lock.max_attempts() {
            return;
        }
        lock.lower_limit(allowed, now);
        self.save(lock);
        *self.tpm_cap.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(TpmCap { tpm_tries, allowed });
    }

    /// Locks the state, going on after a panic elsewhere: the counter is plain data.
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops the service before the Agent exits on `SIGTERM` or `SIGINT`: waits until the newest
    /// counter is on disk, then keeps the counter locked until the process ends, so that no wrong
    /// PIN is counted after the last save and lost with the process
    /// (`a_stop_writes_the_count_that_was_not_saved_yet`,
    /// `after_a_stop_no_attempt_changes_the_count`). Every later call on the service, a second
    /// `stop` too, waits until the process ends, so call it once, just before the exit.
    pub fn stop(&self) {
        // The counter stays locked, because the guard is never dropped: whatever runs between here
        // and the exit can neither count a wrong PIN that would not be saved nor let an attempt
        // through without counting it.
        let _kept_until_the_exit = ManuallyDrop::new(self.state());
        self.close_writer();
    }

    /// Tells the writer thread to write what is pending and end, and waits for it.
    fn close_writer(&self) {
        let (slot, wake) = &*self.slot;
        slot.lock().unwrap_or_else(PoisonError::into_inner).closing = true;
        wake.notify_one();
        let writer = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(writer) = writer {
            let _ = writer.join();
        }
    }

    /// Hands a copy of the counter to the writer thread; the caller does not wait for the disk.
    fn save(&self, lock: &PinLock) {
        let (slot, wake) = &*self.slot;
        slot.lock().unwrap_or_else(PoisonError::into_inner).pending = Some(lock.clone());
        wake.notify_one();
    }

    /// Whether `uid` may try a PIN at time `now`, in seconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// [`PinLockError::Locked`] while the user is locked; [`PinLockError::BadRecords`] when the
    /// lockout file cannot be trusted.
    pub fn check(&self, uid: u32, now: u64) -> Result<(), PinLockError> {
        match &*self.state() {
            State::Trusted(lock) => lock.check(uid, now),
            State::Untrusted => Err(PinLockError::BadRecords),
        }
    }

    /// Reserves one try of `uid` before the TPM is asked: it is counted and saved at once, so that
    /// the tries that are running never exceed the limit and a crash cannot lose one (R-02, #345).
    /// Settle the returned [`Attempt`] with [`Attempt::failed`] or [`Attempt::succeeded`]; dropping
    /// it gives the try back, for a PIN that could not be checked at all.
    ///
    /// # Errors
    ///
    /// [`PinLockError::Locked`] while the user is locked; [`PinLockError::Busy`] when the tries that
    /// are running use up the limit; [`PinLockError::BadRecords`] when the lockout file cannot be
    /// trusted.
    pub fn reserve(&self, uid: u32, now: u64) -> Result<Attempt<&Self>, PinLockError> {
        self.count_one(uid, now)?;
        Ok(Attempt {
            service: self,
            uid,
            settled: false,
        })
    }

    /// [`Self::reserve`] for a try that is settled elsewhere, by whoever learns whether the PIN was
    /// right: the attempt keeps the lock alive and can be handed on
    /// (`a_try_that_is_handed_on_counts_until_it_is_settled`).
    ///
    /// # Errors
    ///
    /// As [`Self::reserve`].
    pub fn reserve_shared(
        self: &Arc<Self>,
        uid: u32,
        now: u64,
    ) -> Result<Attempt<Arc<Self>>, PinLockError> {
        self.count_one(uid, now)?;
        Ok(Attempt {
            service: Arc::clone(self),
            uid,
            settled: false,
        })
    }

    /// Counts and saves one running try of `uid`.
    fn count_one(&self, uid: u32, now: u64) -> Result<(), PinLockError> {
        let mut state = self.state();
        let State::Trusted(lock) = &mut *state else {
            return Err(PinLockError::BadRecords);
        };
        lock.reserve(uid, now)?;
        self.save(lock);
        Ok(())
    }

    /// Settles a reserved try as wrong: starts the lockout when the limit is reached.
    fn settle_failed(&self, uid: u32, now: u64) -> Result<u64, PinLockError> {
        let mut state = self.state();
        let State::Trusted(lock) = &mut *state else {
            return Err(PinLockError::BadRecords);
        };
        let started = lock.settle_failed(uid, now);
        self.save(lock);
        Ok(started)
    }

    /// Gives a reserved try back.
    fn give_back(&self, uid: u32) {
        let mut state = self.state();
        if let State::Trusted(lock) = &mut *state {
            lock.give_back(uid);
            self.save(lock);
        }
    }

    /// Counts one wrong PIN for `uid`. Returns the lockout in seconds that this failure started,
    /// or 0. The counter is saved in the background.
    ///
    /// # Errors
    ///
    /// [`PinLockError::BadRecords`] when the lockout file cannot be trusted; nothing changes.
    pub fn record_failure(&self, uid: u32, now: u64) -> Result<u64, PinLockError> {
        let mut state = self.state();
        let State::Trusted(lock) = &mut *state else {
            return Err(PinLockError::BadRecords);
        };
        let started = lock.record_failure(uid, now);
        self.save(lock);
        Ok(started)
    }

    /// A correct PIN: forgets the user's record. The counter is saved in the background.
    ///
    /// # Errors
    ///
    /// [`PinLockError::BadRecords`] when the lockout file cannot be trusted; nothing changes.
    pub fn record_pin_success(&self, uid: u32) -> Result<(), PinLockError> {
        let mut state = self.state();
        let State::Trusted(lock) = &mut *state else {
            return Err(PinLockError::BadRecords);
        };
        lock.record_pin_success(uid);
        self.save(lock);
        Ok(())
    }

    /// What the lock says about `uid` at time `now`.
    pub fn status_of(&self, uid: u32, now: u64) -> LockStatus {
        match self.check(uid, now) {
            Ok(()) => LockStatus::Unlocked,
            Err(PinLockError::Locked { retry_after_secs }) => {
                LockStatus::LockedFor(retry_after_secs)
            }
            Err(PinLockError::BadRecords) => LockStatus::Untrusted,
            // `check` never says so: only a reservation does.
            Err(PinLockError::Busy) => LockStatus::Unlocked,
        }
    }
}

/// One try that was reserved before the TPM was asked. Settle it; if it is dropped without an
/// answer (the PIN could not be checked, the prompt was closed) the try is given back.
pub struct Attempt<S: Deref<Target = PinLockService>> {
    /// The lock the try was reserved in: borrowed, or shared when the attempt is handed on.
    service: S,
    /// The user whose try it is.
    uid: u32,
    /// Whether it was settled.
    settled: bool,
}

impl<S: Deref<Target = PinLockService>> Attempt<S> {
    /// The PIN was wrong at time `now`. Returns the lockout in seconds that this started, or 0.
    ///
    /// # Errors
    ///
    /// [`PinLockError::BadRecords`] when the lockout file cannot be trusted.
    pub fn failed(mut self, now: u64) -> Result<u64, PinLockError> {
        self.settled = true;
        self.service.settle_failed(self.uid, now)
    }

    /// The PIN was right: forgets the user's record, the tries that were running included.
    ///
    /// # Errors
    ///
    /// [`PinLockError::BadRecords`] when the lockout file cannot be trusted.
    pub fn succeeded(mut self) -> Result<(), PinLockError> {
        self.settled = true;
        self.service.record_pin_success(self.uid)
    }
}

impl<S: Deref<Target = PinLockService>> Drop for Attempt<S> {
    fn drop(&mut self) {
        if !self.settled {
            self.service.give_back(self.uid);
        }
    }
}

impl Drop for PinLockService {
    /// Writes what is pending and stops the writer.
    fn drop(&mut self) {
        self.close_writer();
    }
}

/// The writer thread: saves the newest pending counter, and stops once it is closed and nothing
/// is pending. A failed save is reported once on standard error and tried again at the next
/// change.
fn write_until_closed(slot: &(Mutex<Slot>, Condvar), saver: &Saver) {
    let (state, wake) = slot;
    loop {
        let next = {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(lock) = guard.pending.take() {
                    break Some(lock);
                }
                if guard.closing {
                    break None;
                }
                guard = wake.wait(guard).unwrap_or_else(PoisonError::into_inner);
            }
        };
        let Some(lock) = next else { return };
        if let Err(error) = saver(&lock) {
            eprintln!("linuxhello-agent: the PIN lockout file was not saved: {error}");
        }
    }
}

#[cfg(test)]
mod tests;
