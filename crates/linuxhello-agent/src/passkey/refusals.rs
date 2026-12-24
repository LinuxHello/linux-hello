//! Which request each user refused just now, so that the same request is not asked again (#738).
//!
//! In plain words: the person says no in the passkey window, and the Agent answers the browser with
//! the CTAP2 status `0x27`. Chromium stops there. Firefox takes that status as "the finger did not
//! match" and sends the same request again at once, so the window would open again and again. No other
//! status stops both browsers. So the Agent remembers the refusal for a few seconds, and
//! [`PasskeyBackend`](super::PasskeyBackend) answers a repeat with `0x30`, which stops Firefox,
//! without a window.
//!
//! A repeat has the same command and the same client data hash. That hash covers the website's
//! challenge, which is new for each attempt, so a person who tries again is asked again. The memory
//! only ever turns a question into a refusal; it never lets anything through.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::bus::ctap::Command;

/// How long a refusal is remembered. Firefox repeats within a second. Short, for a website that uses
/// one challenge twice.
pub const REMEMBERED: Duration = Duration::from_secs(5);

/// A request that was refused.
struct Refused {
    /// Its command.
    command: Command,
    /// Its client data hash.
    hash: [u8; 32],
    /// When it was refused.
    at: Instant,
}

/// The last refusal of each user: one entry per uid.
#[derive(Default)]
pub struct Refusals(Mutex<HashMap<u32, Refused>>);

impl Refusals {
    /// `uid` refused, at `now`, the request `command` with the client data hash `hash`.
    pub fn note(&self, uid: u32, command: Command, hash: [u8; 32], now: Instant) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                uid,
                Refused {
                    command,
                    hash,
                    at: now,
                },
            );
    }

    /// Whether the request is the one `uid` refused less than [`REMEMBERED`] before `now`.
    pub fn repeats(&self, uid: u32, command: Command, hash: &[u8; 32], now: Instant) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .is_some_and(|refused| {
                refused.command == command
                    && refused.hash == *hash
                    && now.saturating_duration_since(refused.at) < REMEMBERED
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{Refusals, REMEMBERED};
    use crate::bus::ctap::Command::{GetAssertion, MakeCredential};
    use std::time::{Duration, Instant};

    #[test]
    fn only_the_same_request_of_the_same_user_is_a_repeat() {
        let refusals = Refusals::default();
        let now = Instant::now();
        assert!(!refusals.repeats(1000, GetAssertion, &[3; 32], now));
        refusals.note(1000, GetAssertion, [3; 32], now);
        assert!(refusals.repeats(1000, GetAssertion, &[3; 32], now));
        assert!(!refusals.repeats(1001, GetAssertion, &[3; 32], now));
        assert!(!refusals.repeats(1000, MakeCredential, &[3; 32], now));
        assert!(!refusals.repeats(1000, GetAssertion, &[4; 32], now));
    }

    #[test]
    fn a_refusal_is_forgotten_after_a_few_seconds() {
        let refusals = Refusals::default();
        let now = Instant::now();
        refusals.note(1000, GetAssertion, [3; 32], now);
        let late = now + REMEMBERED;
        assert!(refusals.repeats(
            1000,
            GetAssertion,
            &[3; 32],
            late - Duration::from_millis(1)
        ));
        assert!(!refusals.repeats(1000, GetAssertion, &[3; 32], late));
    }
}
