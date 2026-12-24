//! The request loop of one key: joins the CTAPHID framing (#544) and the CTAP2 translation (#557)
//! into one call on the Agent per request, and writes the Agent's answer back (ADR-0033,
//! decisions 1, 4 and 6; #559).
//!
//! C4 component: `ctapTranslator`
//!
//! In plain words: a browser writes 64-byte reports to a key. [`KeyRequests`] passes them to the
//! key's [`Assembler`], decodes each whole CTAP2 message, and asks its caller to make one call on
//! the Agent for it ([`Action::Call`]). While the call is pending it keeps the browser waiting with
//! a keep-alive every [`KEEPALIVE_EVERY`], turns a browser's cancel into one [`Action::Cancel`],
//! and tells any other request that the key is busy, as a real key does. When the Agent answers,
//! it encodes the answer and writes it back on the request's channel.
//!
//! It decides nothing about what a request may do: the Agent does. It reads neither the device,
//! the bus nor the clock; its caller does all three (#574) and passes the time in, so that every
//! rule is tested here. Anything unexpected ends the request with an error, never with a success
//! the Agent did not give.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use linuxhello_dbus::ctap_status;
use zbus::OwnedVariant;

use crate::ctap2::{self, Request};
use crate::ctaphid::{
    self, Assembler, Step, CBOR, ERR_CHANNEL_BUSY, ERR_INVALID_CMD, KEEPALIVE_PROCESSING,
    KEEPALIVE_UP_NEEDED, PING, REPORT_LEN, WINK,
};

/// How often a pending request sends a keep-alive (ADR-0033, decision 6).
pub const KEEPALIVE_EVERY: Duration = Duration::from_millis(100);

/// How long the helper waits for the Agent's answer: the Agent's own limit of 120 seconds plus a
/// margin, so that the Agent's `0x2F` arrives first (ADR-0033, decision 6).
pub const HELPER_WAIT: Duration = Duration::from_secs(125);

/// The CTAP2 status the browser gets when the call itself failed (ADR-0033, decision 1).
const OTHER: u8 = ctap2::ERR_OTHER;

/// What the caller does next.
#[derive(Debug, PartialEq)]
pub enum Action {
    /// Write these reports to the key, in order, as `UHID_INPUT2` events.
    Write(Vec<[u8; REPORT_LEN]>),
    /// Call the matching `Ctap` member of `Agent1` for the key's owner, with this request number,
    /// and pass its result to [`KeyRequests::answered`].
    Call {
        /// The number that names the request in `CtapCancel` and `CtapStatus`.
        request: u32,
        /// The decoded request.
        call: Request,
    },
    /// Call `CtapCancel` for the key's owner and this request number.
    Cancel {
        /// The request to cancel.
        request: u32,
    },
}

/// What a call on the Agent returned.
#[derive(Debug)]
pub enum Outcome {
    /// What `CtapGetInfo` returned.
    Info(HashMap<String, OwnedVariant>),
    /// The status and result `CtapMakeCredential` or `CtapGetAssertion` returned.
    Answer(u8, HashMap<String, OwnedVariant>),
    /// The call failed with a D-Bus error: the browser gets `0x7F`.
    Refused,
}

/// The request in flight on a key.
#[derive(Debug)]
struct InFlight {
    /// Its number.
    request: u32,
    /// The channel to answer on.
    cid: u32,
    /// Which command it is, for the encoder.
    kind: Kind,
    /// When the call was asked for.
    started: Instant,
    /// When the last keep-alive was sent, or the call asked for.
    last_keepalive: Instant,
    /// Whether the Agent said the request waits for the user.
    waits_for_user: bool,
    /// Whether a `CtapCancel` was already asked for.
    cancelled: bool,
}

/// The three commands a call can be for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `authenticatorGetInfo`.
    GetInfo,
    /// `authenticatorMakeCredential`.
    MakeCredential,
    /// `authenticatorGetAssertion`.
    GetAssertion,
}

/// The request numbers of the whole helper. The Agent's `CtapStatus(request, status)` names a
/// request but not its key, so every key of the helper takes its numbers from one counter, and a
/// number names one request across the helper (ADR-0033, decision 1; #577).
#[derive(Debug)]
pub struct RequestNumbers(AtomicU32);

impl Default for RequestNumbers {
    fn default() -> Self {
        Self(AtomicU32::new(1))
    }
}

impl RequestNumbers {
    /// A counter whose next number is `first`, or 1 when `first` is 0.
    #[cfg(test)]
    pub(crate) fn starting_at(first: u32) -> Self {
        Self(AtomicU32::new(first))
    }

    /// The next number: never 0; after `u32::MAX` it starts again at 1.
    pub fn next(&self) -> u32 {
        loop {
            let n = self.0.fetch_add(1, Ordering::Relaxed);
            if n != 0 {
                return n;
            }
        }
    }
}

/// The request state of one key: its framing, and at most one request in flight.
#[derive(Debug)]
pub struct KeyRequests {
    /// The key's CTAPHID framing.
    assembler: Assembler,
    /// The request waiting for the Agent, if any.
    in_flight: Option<InFlight>,
    /// Where the key's request numbers come from.
    numbers: Arc<RequestNumbers>,
}

impl Default for KeyRequests {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyRequests {
    /// A key with no channel and no request, with request numbers of its own.
    #[must_use]
    pub fn new() -> Self {
        Self::sharing(Arc::new(RequestNumbers::default()))
    }

    /// A key with no channel and no request that takes its request numbers from `numbers`.
    #[must_use]
    pub fn sharing(numbers: Arc<RequestNumbers>) -> Self {
        Self {
            assembler: Assembler::new(),
            in_flight: None,
            numbers,
        }
    }

    /// Takes one report the browser wrote at `now`.
    pub fn report(&mut self, report: &[u8; REPORT_LEN], now: Instant) -> Vec<Action> {
        match self.assembler.push(report, now) {
            Step::Nothing => Vec::new(),
            Step::Reply(reports) => vec![Action::Write(reports)],
            Step::Cancel { cid } => self.cancel(cid),
            Step::Request { cid, cmd, data } => self.message(cid, cmd, &data, now),
        }
    }

    /// Takes the `CtapStatus` signal for `request`.
    pub fn status(&mut self, request: u32, status: u8) -> Vec<Action> {
        if let Some(flight) = self.in_flight.as_mut() {
            if flight.request == request && status == ctap_status::WAITS_FOR_USER {
                flight.waits_for_user = true;
            }
        }
        Vec::new()
    }

    /// Takes what the call for `request` returned, at `now`. An answer for a request that is not
    /// in flight is dropped.
    pub fn answered(&mut self, request: u32, outcome: Outcome, _now: Instant) -> Vec<Action> {
        let Some(flight) = self.in_flight.take_if(|f| f.request == request) else {
            return Vec::new();
        };
        let encoded = match (flight.kind, outcome) {
            (_, Outcome::Refused) => Err(OTHER),
            (Kind::GetInfo, Outcome::Info(info)) => ctap2::encode_info(&info),
            (Kind::MakeCredential, Outcome::Answer(status, result)) => {
                ctap2::encode_make_credential(status, &result)
            }
            (Kind::GetAssertion, Outcome::Answer(status, result)) => {
                ctap2::encode_get_assertion(status, &result)
            }
            // An outcome of the wrong shape for the command.
            _ => Err(OTHER),
        };
        let bytes = encoded.unwrap_or_else(|status| vec![status]);
        vec![cbor(flight.cid, &bytes)]
    }

    /// Moves the key's time to `now`: the framing's timeout, the keep-alive and the helper's wait.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        if let Step::Reply(reports) = self.assembler.expire(now) {
            actions.push(Action::Write(reports));
        }
        let Some(flight) = self.in_flight.as_mut() else {
            return actions;
        };
        if now.saturating_duration_since(flight.started) >= HELPER_WAIT {
            if let Some(flight) = self.in_flight.take() {
                actions.push(cbor(flight.cid, &[OTHER]));
                if flight.kind != Kind::GetInfo {
                    actions.push(Action::Cancel {
                        request: flight.request,
                    });
                }
            }
            return actions;
        }
        if now.saturating_duration_since(flight.last_keepalive) >= KEEPALIVE_EVERY {
            flight.last_keepalive = now;
            let status = if flight.waits_for_user {
                KEEPALIVE_UP_NEEDED
            } else {
                KEEPALIVE_PROCESSING
            };
            actions.push(Action::Write(vec![ctaphid::keepalive(flight.cid, status)]));
        }
        actions
    }

    /// A browser's cancel on channel `cid`: one `CtapCancel` for the request in flight there.
    fn cancel(&mut self, cid: u32) -> Vec<Action> {
        match self.in_flight.as_mut() {
            Some(flight)
                if flight.cid == cid && !flight.cancelled && flight.kind != Kind::GetInfo =>
            {
                flight.cancelled = true;
                vec![Action::Cancel {
                    request: flight.request,
                }]
            }
            _ => Vec::new(),
        }
    }

    /// No program has the key open any more, so nobody can receive an answer: the request in flight
    /// is cancelled as if its browser had cancelled it (#736). A browser that quits sends no cancel.
    pub fn closed(&mut self) -> Vec<Action> {
        match &self.in_flight {
            Some(flight) => self.cancel(flight.cid),
            None => Vec::new(),
        }
    }

    /// A whole message `cmd`/`data` on channel `cid`.
    fn message(&mut self, cid: u32, cmd: u8, data: &[u8], now: Instant) -> Vec<Action> {
        if self.in_flight.is_some() {
            return vec![Action::Write(vec![ctaphid::error(cid, ERR_CHANNEL_BUSY)])];
        }
        match cmd {
            CBOR => match ctap2::decode(data) {
                Ok(call) => self.call(cid, call, now),
                Err(status) => vec![cbor(cid, &[status])],
            },
            PING => vec![write(cid, PING, data)],
            WINK => vec![write(cid, WINK, &[])],
            // CTAPHID_MSG, CTAPHID_LOCK and any other command (CANCEL never reaches here: the
            // framing turns it into Step::Cancel).
            _ => vec![Action::Write(vec![ctaphid::error(cid, ERR_INVALID_CMD)])],
        }
    }

    /// Puts `call` in flight on channel `cid` and asks the caller to make it.
    fn call(&mut self, cid: u32, call: Request, now: Instant) -> Vec<Action> {
        let request = self.numbers.next();
        let kind = match call {
            Request::GetInfo => Kind::GetInfo,
            Request::MakeCredential(_) => Kind::MakeCredential,
            Request::GetAssertion(_) => Kind::GetAssertion,
        };
        self.in_flight = Some(InFlight {
            request,
            cid,
            kind,
            started: now,
            last_keepalive: now,
            waits_for_user: false,
            cancelled: false,
        });
        vec![Action::Call { request, call }]
    }
}

/// The CTAP2 answer `bytes` as a `CTAPHID_CBOR` message on channel `cid`; `0x7F` alone when it
/// does not fit.
fn cbor(cid: u32, bytes: &[u8]) -> Action {
    ctaphid::frames(cid, CBOR, bytes).map_or_else(|_| write(cid, CBOR, &[OTHER]), Action::Write)
}

/// The message `cmd`/`data` on channel `cid`; `ERR_OTHER` of CTAPHID when it does not fit.
fn write(cid: u32, cmd: u8, data: &[u8]) -> Action {
    Action::Write(
        ctaphid::frames(cid, cmd, data)
            .unwrap_or_else(|_| vec![ctaphid::error(cid, ctaphid::ERR_OTHER)]),
    )
}

#[cfg(test)]
mod tests;
