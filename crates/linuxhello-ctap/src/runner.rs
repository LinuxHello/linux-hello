//! The runner of one key: reads the key's `/dev/uhid` file, drives its request loop
//! ([`KeyRequests`], #559), writes the answers back and makes the calls on the Agent (ADR-0033,
//! decision 6; #574).
//!
//! C4 component: `ctapTranslator`
//!
//! In plain words: [`read_events`] runs on a thread of its own, blocked on the key's file, and
//! passes each record it reads to the key's runner. [`run_key`] waits for that input, for the
//! Agent's answers and for its `CtapStatus` signals, and moves the loop's clock at least every
//! [`KEEPALIVE_EVERY`] so that a browser waiting for the Agent gets its keep-alives. Each call on
//! the Agent runs on a thread of its own and sends its result back as input, so a call that waits
//! for the user never holds up the keep-alives.
//!
//! The runner decides nothing: every rule is in [`KeyRequests`]. It knows the Agent only through
//! the [`Agent`] trait; #576 implements that trait on the system bus.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use zbus::OwnedVariant;

use crate::ctap2::{Params, Request};
use crate::requests::{Action, KeyRequests, Outcome, RequestNumbers, KEEPALIVE_EVERY};
use crate::uhid::{self, Event, READ_LEN};

/// A call on the Agent failed with any D-Bus error; the browser gets `0x7F`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallFailed;

/// The `Ctap` members of `io.github.LinuxHello.Agent1`, for the key's owner.
pub trait Agent: Send + Sync + 'static {
    /// `CtapGetInfo(uid)`.
    ///
    /// # Errors
    ///
    /// Any error of the call.
    fn get_info(&self, uid: u32) -> Result<HashMap<String, OwnedVariant>, CallFailed>;
    /// `CtapMakeCredential(uid, request, params)`.
    ///
    /// # Errors
    ///
    /// Any error of the call.
    fn make_credential(
        &self,
        uid: u32,
        request: u32,
        params: &Params,
    ) -> Result<(u8, HashMap<String, OwnedVariant>), CallFailed>;
    /// `CtapGetAssertion(uid, request, params)`.
    ///
    /// # Errors
    ///
    /// Any error of the call.
    fn get_assertion(
        &self,
        uid: u32,
        request: u32,
        params: &Params,
    ) -> Result<(u8, HashMap<String, OwnedVariant>), CallFailed>;
    /// `CtapCancel(uid, request)`; its result changes nothing here.
    fn cancel(&self, uid: u32, request: u32);
}

/// What a key's runner waits for.
#[derive(Debug)]
pub enum Input {
    /// One record read from the key's file.
    Event(Vec<u8>),
    /// The Agent's `CtapStatus` signal for a request of this key.
    Status {
        /// The request it names.
        request: u32,
        /// Its status value.
        status: u8,
    },
    /// What a call on the Agent returned.
    Answer {
        /// The request the call was for.
        request: u32,
        /// Its result.
        outcome: Outcome,
    },
    /// End the runner: the key is being removed.
    Stop,
}

/// Reads records from `device` and sends each to `to` as [`Input::Event`], until it reads
/// `UHID_STOP` ([`Event::Stop`], which it does not pass on), a read fails or finds the end of the
/// file, or nobody receives any more.
///
/// A read of `/dev/uhid` blocks until a record comes, so the reader of a removed key needs a
/// record to end on. Per `drivers/hid/uhid.c`, removing the device stops its HID driver, and the
/// driver's stop queues `UHID_STOP` on the file (`uhid_hid_stop`), which stays readable until the
/// file is closed (#578).
pub fn read_events<R: Read>(mut device: R, to: Sender<Input>) {
    let mut buf = vec![0u8; READ_LEN];
    loop {
        match device.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) if uhid::parse(&buf[..n]) == Event::Stop => return,
            Ok(n) => {
                if to.send(Input::Event(buf[..n].to_vec())).is_err() {
                    return;
                }
            }
        }
    }
}

/// Runs the key of `uid` until [`Input::Stop`], until every sender of `inputs` is gone, or until
/// a write to `device` fails. The key takes its request numbers from `numbers`, which every key of
/// the helper shares (#577). `me` is a sender of `inputs`, for the answers of the calls.
pub fn run_key<A: Agent, W: Write>(
    uid: u32,
    mut device: W,
    agent: Arc<A>,
    numbers: Arc<RequestNumbers>,
    inputs: Receiver<Input>,
    me: Sender<Input>,
) {
    let mut key = KeyRequests::sharing(numbers);
    loop {
        let actions = match inputs.recv_timeout(KEEPALIVE_EVERY) {
            Ok(Input::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(Input::Event(bytes)) => match uhid::parse(&bytes) {
                Event::Output(report) => key.report(&report, Instant::now()),
                Event::Close => key.closed(),
                Event::Stop | Event::Other => Vec::new(),
            },
            Ok(Input::Status { request, status }) => key.status(request, status),
            Ok(Input::Answer { request, outcome }) => {
                key.answered(request, outcome, Instant::now())
            }
            Err(RecvTimeoutError::Timeout) => Vec::new(),
        };
        let ticked = key.tick(Instant::now());
        for action in actions.into_iter().chain(ticked) {
            if !act(uid, action, &mut device, &agent, &me) {
                return;
            }
        }
    }
}

/// Carries out one action; false when the device can no longer be written.
fn act<A: Agent, W: Write>(
    uid: u32,
    action: Action,
    device: &mut W,
    agent: &Arc<A>,
    me: &Sender<Input>,
) -> bool {
    match action {
        Action::Write(reports) => reports
            .iter()
            .all(|report| device.write_all(&uhid::input2(report)).is_ok()),
        Action::Call { request, call } => {
            let agent = Arc::clone(agent);
            let me = me.clone();
            thread::spawn(move || {
                let outcome = match call {
                    Request::GetInfo => agent.get_info(uid).map(Outcome::Info),
                    Request::MakeCredential(params) => agent
                        .make_credential(uid, request, &params)
                        .map(|(status, result)| Outcome::Answer(status, result)),
                    Request::GetAssertion(params) => agent
                        .get_assertion(uid, request, &params)
                        .map(|(status, result)| Outcome::Answer(status, result)),
                };
                let outcome = outcome.unwrap_or(Outcome::Refused);
                // The runner may have ended meanwhile; then nobody waits for the answer.
                let _ = me.send(Input::Answer { request, outcome });
            });
            true
        }
        Action::Cancel { request } => {
            let agent = Arc::clone(agent);
            thread::spawn(move || agent.cancel(uid, request));
            true
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
