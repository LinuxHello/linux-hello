//! The unlock state manager: closes each user's unlock window when the session locks, when the user
//! logs out, before the machine sleeps and when the Agent starts (ADR-0029, decisions 2 and 6; #502).
//!
//! In plain words: after a user enters the PIN at the login or lock screen, the TPM holds a one-byte
//! record for that user, the *unlock index*, set to 1. While it holds 1, a fingerprint or face match
//! may open the user's root key; the TPM itself checks this. This module ends that *window*: it asks
//! the TPM provider to write 0, signed by the Agent's own TPM key, whenever the person may have left
//! the machine. A reboot empties the index by itself, but a suspend does not, so the Agent writes 0
//! before the machine sleeps.
//!
//! It never opens a window and keeps no record of whether one is open: whether a window is open is
//! only what the TPM says (`unlock_needs_the_pin_again_after_every_boot`, P-07). When in doubt it
//! closes, because closing too often costs a PIN and not closing leaves a window open. A close that
//! fails or takes too long is audited as not closed and never reported as closed
//! (`a_failed_close_is_audited_and_never_reported_as_closed`): the window then stays as the TPM has
//! it until the next close or reboot, the "missed lock" of ADR-0029.
//!
//! The logic here asks two collaborators: a [`Closer`], the TPM provider's close through the PIN
//! records, and [`Sessions`], logind's list of who is logged in. The D-Bus side that turns logind's
//! signals into [`UnlockEvent`]s is `bus::logind`. Every close runs on a thread of its own and is
//! waited for at most [`CLOSE_LIMIT`], so a stuck provider never holds up the bus, the caller or a
//! suspend (`a_stuck_provider_does_not_hold_up_suspend`).
//!
//! C4 component: `unlockState` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::audit::{Audit, CloseCause, Event};

/// How long one event's closes may take together before the ones still running count as not
/// closed: below logind's own limit on a delay of sleep (`InhibitDelayMaxSec`, 5 seconds by
/// default), so that the Agent's closes end before the machine sleeps.
pub const CLOSE_LIMIT: Duration = Duration::from_secs(3);

/// Why a close failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseFault;

/// What closes the windows: the TPM provider, through the users' PIN records.
pub trait Closer: Send + Sync {
    /// The users whose record has an unlock index that the Agent's current key can close.
    fn holders(&self) -> Vec<u32>;

    /// Writes 0 to the unlock index of `uid`. `Ok` also when the window was closed already.
    ///
    /// # Errors
    ///
    /// [`CloseFault`] when the provider or the TPM did not close it.
    fn close(&self, uid: u32) -> Result<(), CloseFault>;
}

/// Who is logged in: logind's list of sessions.
pub trait Sessions: Send + Sync {
    /// The users that have at least one session; `None` when logind did not answer.
    fn users_with_sessions(&self) -> Option<Vec<u32>>;
}

/// What happened, as far as the unlock windows are concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockEvent {
    /// The Agent started.
    Started,
    /// A session of the user `uid` locked: logind's `Lock` signal, or the session's `LockedHint`
    /// turning true.
    Locked {
        /// The session's user, read from logind; `None` when logind did not say, which closes every
        /// window.
        uid: Option<u32>,
    },
    /// A session ended. logind no longer knows its user, so every user with an index and no
    /// session left is closed.
    SessionRemoved,
    /// The machine is about to sleep: logind's `PrepareForSleep(true)`.
    PrepareForSleep,
}

/// How the close of one user's window ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    /// The user.
    pub uid: u32,
    /// Why it was closed.
    pub cause: CloseCause,
    /// Whether the provider said it is closed. `false` for a fault and for a close still running at
    /// the limit.
    pub done: bool,
}

/// The unlock state manager.
pub struct UnlockState {
    /// What closes.
    closer: Arc<dyn Closer>,
    /// Who is logged in.
    sessions: Arc<dyn Sessions>,
    /// Where each close is recorded.
    audit: Option<Arc<Audit>>,
    /// How long one event's closes may take.
    limit: Duration,
}

impl UnlockState {
    /// The manager over `closer` and `sessions`, with the limit [`CLOSE_LIMIT`].
    pub fn new(closer: Arc<dyn Closer>, sessions: Arc<dyn Sessions>) -> Self {
        Self {
            closer,
            sessions,
            audit: None,
            limit: CLOSE_LIMIT,
        }
    }

    /// The same manager recording every close to `audit`.
    #[must_use]
    pub fn with_audit(self, audit: Arc<Audit>) -> Self {
        Self {
            audit: Some(audit),
            ..self
        }
    }

    /// The same manager with another limit, for tests.
    #[must_use]
    pub fn with_limit(self, limit: Duration) -> Self {
        Self { limit, ..self }
    }

    /// Closes the windows `event` ends, and returns how each close ended. It returns when every
    /// close has ended or the limit has passed, whichever is first; a close still running then is
    /// not closed.
    ///
    /// - [`UnlockEvent::Started`] and [`UnlockEvent::PrepareForSleep`] close every user's window.
    /// - [`UnlockEvent::Locked`] closes that user's window only, and every window when the user is
    ///   not known.
    /// - [`UnlockEvent::SessionRemoved`] closes the window of every user who has no session left,
    ///   and of every user when logind does not answer.
    ///
    /// A user whose record has no unlock index the Agent can close gets no close
    /// (`a_user_without_an_unlock_index_gets_no_close`).
    pub fn handle(&self, event: UnlockEvent) -> Vec<Closed> {
        let holders = self.closer.holders();
        let (users, cause): (Vec<u32>, CloseCause) = match event {
            UnlockEvent::Started => (holders, CloseCause::Start),
            UnlockEvent::PrepareForSleep => (holders, CloseCause::Suspend),
            UnlockEvent::Locked { uid } => (
                holders
                    .into_iter()
                    .filter(|holder| uid.is_none_or(|uid| *holder == uid))
                    .collect(),
                CloseCause::Lock,
            ),
            UnlockEvent::SessionRemoved => {
                let users = match self.sessions.users_with_sessions() {
                    Some(present) => holders
                        .into_iter()
                        .filter(|holder| !present.contains(holder))
                        .collect(),
                    // logind did not answer: close, the safe direction
                    // (`a_logout_closes_the_window_when_logind_does_not_answer`).
                    None => holders,
                };
                (users, CloseCause::Logout)
            }
        };
        let closed = self.close_all(&users, cause);
        if let Some(audit) = &self.audit {
            for close in &closed {
                audit.record(if close.done {
                    Event::window_closed(close.uid, close.cause)
                } else {
                    Event::window_not_closed(close.uid, close.cause)
                });
            }
        }
        closed
    }

    /// Closes the windows of `users` one after another on a thread of its own, and waits for them at
    /// most the limit. The provider answers one request at a time, so closing in parallel would not
    /// be faster.
    fn close_all(&self, users: &[u32], cause: CloseCause) -> Vec<Closed> {
        if users.is_empty() {
            return Vec::new();
        }
        let (sender, receiver) = mpsc::channel();
        let closer = Arc::clone(&self.closer);
        let queue = users.to_vec();
        std::thread::spawn(move || {
            for uid in queue {
                let done = closer.close(uid).is_ok();
                if sender.send((uid, done)).is_err() {
                    return;
                }
            }
        });
        let deadline = Instant::now() + self.limit;
        let mut done = Vec::new();
        while done.len() < users.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(left) {
                Ok(answer) => done.push(answer),
                Err(_) => break,
            }
        }
        users
            .iter()
            .map(|uid| Closed {
                uid: *uid,
                cause,
                done: done.contains(&(*uid, true)),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
