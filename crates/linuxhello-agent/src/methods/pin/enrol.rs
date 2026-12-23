//! The work behind `SetPin` and `ChangePin` (ADR-0021, amendment 2026-11-20): wait for the PINs
//! that the caller sends on the PIN socket, make or change the user's root key, and say how it
//! ended.
//!
//! Setting a PIN takes one PIN, the new one. Changing it takes two, the current one first. The PINs
//! arrive through the [`PinInbox`], the way a sign-in's PIN does. A wrong current PIN is counted by
//! the per-user lock like a wrong sign-in PIN, so the change cannot be used to guess a PIN without
//! the lockout (`change_pin_with_a_wrong_current_pin_changes_nothing_and_counts`).

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use linuxhello_dbus::{PromptReason, PromptResult};
use linuxhello_kpxc_bridge::wire::Named;
use linuxhello_tpm_provider::wire::Password;
use zeroize::Zeroizing;

use super::tpm::EnrolError;
use super::{PinInbox, PinVerifier, Waiting};
use crate::orchestrator::Cancel;
use crate::pinlock::service::PinLockService;
use crate::pinlock::PinLockError;
use crate::pinsocket::PinTarget;
use crate::policy::view::PinRules;
use crate::state::Outcome;

/// How often a waiting job looks at whether its prompt was closed.
const CANCEL_POLL: Duration = Duration::from_millis(100);

/// What sets and changes a user's PIN: the TPM provider in production, a stand-in in a test.
pub trait PinEnrolment: Send + Sync {
    /// Whether the user already has a PIN.
    fn has_pin(&self, uid: u32) -> bool;

    /// Sets the first PIN of `uid`.
    ///
    /// # Errors
    ///
    /// [`EnrolError`]; nothing is written unless the key was made.
    fn set(&self, uid: u32, pin: &[u8]) -> Result<(), EnrolError>;

    /// Changes the PIN of `uid` from `old` to `new`, which may not be the current PIN nor one of the
    /// last `history` PINs that were replaced.
    ///
    /// # Errors
    ///
    /// [`EnrolError`]; a wrong `old` changes nothing.
    fn change(&self, uid: u32, old: &[u8], new: &[u8], history: u32) -> Result<(), EnrolError>;

    /// Deletes the PIN record of `uid` and the wrapped root key in it, for the destructive reset
    /// of ADR-0003. Deleting a record that is not there succeeds. A stand-in that cannot do it
    /// refuses.
    ///
    /// # Errors
    ///
    /// [`EnrolError::Record`] when the record could not be deleted.
    fn forget(&self, _uid: u32) -> Result<(), EnrolError> {
        Err(EnrolError::Record)
    }

    /// Has the TPM seal `password`, the one of the person's passkey file, under the root key of `uid`
    /// opened with `pin`, and keeps the sealed copy in place of an earlier one (ADR-0035, amendment of
    /// 2026-12-22, part 3). A stand-in that cannot do it refuses.
    ///
    /// # Errors
    ///
    /// [`EnrolError`]; an earlier copy is then still there, unchanged
    /// (`a_wrong_pin_seals_nothing_and_keeps_the_earlier_copy`).
    fn seal_file_password(
        &self,
        _uid: u32,
        _pin: &[u8],
        _password: Password,
    ) -> Result<(), EnrolError> {
        Err(EnrolError::Record)
    }
}

/// The registration that makes the PIN socket hand `uid`'s PINs to a job. Made before the call
/// that starts the job returns, so that no PIN sent right after it can be lost.
pub struct PinWait {
    /// The registration in the inbox; dropping it removes it.
    _registration: Waiting,
    /// Where the PINs arrive.
    receiver: Receiver<Zeroizing<Vec<u8>>>,
}

impl PinInbox {
    /// Registers a job that waits for the PINs announced for the prompt `target`, and for no
    /// others. It never replaces a wait: `None` when the prompt already has one (P-46).
    pub fn wait_for_prompt(self: &Arc<Self>, target: PinTarget) -> Option<PinWait> {
        let (registration, receiver) = self.expect_for(target)?;
        Some(PinWait {
            _registration: registration,
            receiver,
        })
    }
}

impl PinWait {
    /// The next PIN, within `within`; `None` when time runs out, the prompt is closed or the
    /// inbox is gone.
    fn next(&self, cancel: &Cancel, within: Duration) -> Option<Zeroizing<Vec<u8>>> {
        let end = Instant::now() + within;
        loop {
            if cancel.is_cancelled() || Instant::now() >= end {
                return None;
            }
            match self.receiver.recv_timeout(CANCEL_POLL) {
                Ok(pin) => return Some(pin),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        }
    }
}

/// What a job needs besides its PINs.
pub struct Job<'a> {
    /// The user whose PIN it is.
    pub subject: u32,
    /// The PIN rules of the policy: length and the kinds of characters.
    pub rules: &'a PinRules,
    /// How long each PIN may take to arrive.
    pub wait: Duration,
    /// The counter of wrong PINs.
    pub lock: &'a PinLockService,
    /// What makes the key.
    pub enrolment: &'a dyn PinEnrolment,
    /// The time in seconds since the Unix epoch.
    pub clock: fn() -> u64,
}

/// A failure with a reason the client can show.
fn failure(reason: PromptReason) -> Outcome {
    Outcome {
        reason,
        ..Outcome::new(PromptResult::Failure)
    }
}

/// Whether one kind of character is present as the rule demands: `required` needs one,
/// `disallowed` needs none, `allowed` accepts either. A word that is none of the three is refused,
/// so a rule the Agent does not understand never lets a PIN through.
fn kind_ok(rule: &str, present: bool) -> bool {
    match rule {
        "required" => present,
        "disallowed" => !present,
        "allowed" => true,
        _ => false,
    }
}

/// Whether `pin` follows `rules`: its length in characters, and which kinds of characters it has.
/// Digits are the ASCII digits, letters are letters of any alphabet that have a case, and a special
/// character is any other that is not a letter or a digit (a space counts). A PIN that is not text
/// is left to the stretching, which refuses it.
pub fn rules_ok(pin: &[u8], rules: &PinRules) -> bool {
    let Ok(text) = std::str::from_utf8(pin) else {
        return true;
    };
    let length = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
    (rules.min_length..=rules.max_length).contains(&length)
        && kind_ok(&rules.digits, text.chars().any(|c| c.is_ascii_digit()))
        && kind_ok(&rules.lowercase, text.chars().any(char::is_lowercase))
        && kind_ok(&rules.uppercase, text.chars().any(char::is_uppercase))
        && kind_ok(&rules.special, text.chars().any(|c| !c.is_alphanumeric()))
}

/// Sets the first PIN of the subject: waits for one PIN and makes the key.
pub fn run_set(job: &Job<'_>, wait: &PinWait, cancel: &Cancel) -> Outcome {
    let Some(pin) = wait.next(cancel, job.wait) else {
        return failure(PromptReason::Timeout);
    };
    if !rules_ok(&pin, job.rules) {
        return failure(PromptReason::None);
    }
    match job.enrolment.set(job.subject, &pin) {
        Ok(()) => Outcome::new(PromptResult::Success),
        Err(_) => failure(PromptReason::None),
    }
}

/// Changes the PIN of the subject: waits for the current PIN and then the new one, and changes the
/// key's authorisation in place. The current PIN is counted by the lock.
pub fn run_change(job: &Job<'_>, wait: &PinWait, cancel: &Cancel) -> Outcome {
    let now = (job.clock)();
    match job.lock.check(job.subject, now) {
        Ok(()) => {}
        Err(PinLockError::Locked { retry_after_secs }) => {
            return Outcome {
                retry_after: u32::try_from(retry_after_secs).unwrap_or(u32::MAX),
                ..Outcome::new(PromptResult::LockedOut)
            };
        }
        Err(PinLockError::BadRecords | PinLockError::Busy) => return failure(PromptReason::None),
    }
    let Some(old) = wait.next(cancel, job.wait) else {
        return failure(PromptReason::Timeout);
    };
    let Some(new) = wait.next(cancel, job.wait) else {
        return failure(PromptReason::Timeout);
    };
    if !rules_ok(&new, job.rules) {
        return failure(PromptReason::None);
    }
    // The time is read again now that the PINs are here: the wait took up to `job.wait` for each,
    // and a lockout this try starts must count from now, not from before the wait
    // (`a_lockout_started_by_a_wrong_current_pin_counts_from_when_the_pin_arrived`, R-22, #364).
    let now = (job.clock)();
    // The try is reserved before the TPM is asked, like a sign-in's (R-02, #345).
    let attempt = match job.lock.reserve(job.subject, now) {
        Ok(attempt) => attempt,
        Err(PinLockError::Locked { retry_after_secs }) => {
            return Outcome {
                retry_after: u32::try_from(retry_after_secs).unwrap_or(u32::MAX),
                ..Outcome::new(PromptResult::LockedOut)
            };
        }
        Err(PinLockError::BadRecords | PinLockError::Busy) => return failure(PromptReason::None),
    };
    match job
        .enrolment
        .change(job.subject, &old, &new, job.rules.history)
    {
        Ok(()) => match attempt.succeeded() {
            Ok(()) => Outcome::new(PromptResult::Success),
            Err(_) => failure(PromptReason::None),
        },
        Err(EnrolError::WrongPin) => match attempt.failed(now) {
            Ok(0) => failure(PromptReason::NotRecognised),
            Ok(seconds) => Outcome {
                retry_after: u32::try_from(seconds).unwrap_or(u32::MAX),
                ..Outcome::new(PromptResult::LockedOut)
            },
            Err(_) => failure(PromptReason::None),
        },
        Err(_) => failure(PromptReason::None),
    }
}

/// What a check of the current PIN needs, before a change that adds a way in, such as enrolling a
/// finger (ADR-0027, point 2).
pub struct CheckJob<'a> {
    /// The user whose PIN it is.
    pub subject: u32,
    /// How long the PIN may take to arrive.
    pub wait: Duration,
    /// The counter of wrong PINs.
    pub lock: &'a PinLockService,
    /// What checks the PIN through the TPM.
    pub verifier: &'a dyn PinVerifier,
    /// The time in seconds since the Unix epoch.
    pub clock: fn() -> u64,
}

/// Waits for the subject's current PIN and checks it, counted by the lock like a sign-in PIN.
/// `Ok` only for the right PIN; otherwise the outcome the prompt ends with
/// (`enrolment_asks_for_the_pin_first`, `a_wrong_pin_starts_no_enrolment_and_counts`).
///
/// # Errors
///
/// The outcome of a lockout, a PIN that did not come in time, a wrong PIN, or a PIN that could
/// not be checked.
pub fn run_check(job: &CheckJob<'_>, wait: &PinWait, cancel: &Cancel) -> Result<(), Outcome> {
    checked_pin(job, wait, cancel).map(drop)
}

/// The work of [`run_check`], which returns the right PIN.
///
/// # Errors
///
/// Those of [`run_check`].
fn checked_pin(
    job: &CheckJob<'_>,
    wait: &PinWait,
    cancel: &Cancel,
) -> Result<Zeroizing<Vec<u8>>, Outcome> {
    let now = (job.clock)();
    match job.lock.check(job.subject, now) {
        Ok(()) => {}
        Err(PinLockError::Locked { retry_after_secs }) => {
            return Err(Outcome {
                retry_after: u32::try_from(retry_after_secs).unwrap_or(u32::MAX),
                ..Outcome::new(PromptResult::LockedOut)
            });
        }
        Err(PinLockError::BadRecords | PinLockError::Busy) => {
            return Err(failure(PromptReason::None))
        }
    }
    let Some(pin) = wait.next(cancel, job.wait) else {
        return Err(failure(PromptReason::Timeout));
    };
    // The time is read again now that the PIN is here, as in `run_change` (R-22, #364).
    let now = (job.clock)();
    // The try is reserved before the TPM is asked, like a sign-in's (R-02, #345).
    let attempt = match job.lock.reserve(job.subject, now) {
        Ok(attempt) => attempt,
        Err(PinLockError::Locked { retry_after_secs }) => {
            return Err(Outcome {
                retry_after: u32::try_from(retry_after_secs).unwrap_or(u32::MAX),
                ..Outcome::new(PromptResult::LockedOut)
            });
        }
        Err(PinLockError::BadRecords | PinLockError::Busy) => {
            return Err(failure(PromptReason::None))
        }
    };
    match job.verifier.verify(job.subject, &pin) {
        Ok(true) => match attempt.succeeded() {
            Ok(()) => Ok(pin),
            Err(_) => Err(failure(PromptReason::None)),
        },
        Ok(false) => Err(match attempt.failed(now) {
            Ok(0) => failure(PromptReason::NotRecognised),
            Ok(seconds) => Outcome {
                retry_after: u32::try_from(seconds).unwrap_or(u32::MAX),
                ..Outcome::new(PromptResult::LockedOut)
            },
            Err(_) => failure(PromptReason::None),
        }),
        Err(_) => Err(failure(PromptReason::None)),
    }
}

/// What makes a person's passkey file, or says whether a password opens the one that is there: the
/// KeePassXC bridge in production, a stand-in in a test.
pub trait PasskeyFiles: Send + Sync {
    /// Whether the person `uid` now has a passkey file that `password` opens.
    fn set_up(&self, uid: u32, password: Zeroizing<String>) -> bool;

    /// Every passkey in the file of `uid`, opened with `password`; `None` when it could not be read. A
    /// stand-in that cannot do it says so.
    fn list(&self, _uid: u32, _password: Zeroizing<String>) -> Option<Vec<Named>> {
        None
    }
}

/// Sets up the passkey file of the subject (ADR-0021, amendment of 2026-12-23): waits for the PIN and
/// checks it as [`run_check`] does, then waits for the file's password, has `files` make or open the
/// file, and keeps the password sealed by the TPM.
///
/// The password is taken only after the TPM accepted the PIN; one that was sent too early is dropped
/// with the wait (`set_passkey_file_needs_the_pin_first`). It is used as it was typed. One that does not
/// open the file is not kept and counts nothing (`a_password_that_does_not_open_the_file_is_not_kept`).
/// The outcome is then `failure` without a reason, while a wrong PIN has one.
pub fn run_set_passkey_file(
    job: &CheckJob<'_>,
    files: &dyn PasskeyFiles,
    enrolment: &dyn PinEnrolment,
    wait: &PinWait,
    cancel: &Cancel,
) -> Outcome {
    let pin = match checked_pin(job, wait, cancel) {
        Ok(pin) => pin,
        Err(outcome) => return outcome,
    };
    let Some(typed) = wait.next(cancel, job.wait) else {
        return failure(PromptReason::Timeout);
    };
    let Ok(text) = std::str::from_utf8(&typed) else {
        return failure(PromptReason::None);
    };
    let text = Zeroizing::new(text.to_owned());
    // Its length is checked here, before anything is made with it.
    let Some(password) = Password::new(typed) else {
        return failure(PromptReason::None);
    };
    if !files.set_up(job.subject, text) || cancel.is_cancelled() {
        return failure(PromptReason::None);
    }
    match enrolment.seal_file_password(job.subject, &pin, password) {
        Ok(()) => Outcome::new(PromptResult::Success),
        Err(_) => failure(PromptReason::None),
    }
}

#[cfg(test)]
mod tests;
