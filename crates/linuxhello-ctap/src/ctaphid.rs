//! CTAPHID framing: joins the 64-byte reports a browser writes to the security key into whole
//! messages, and cuts the answers back into reports (ADR-0033, decision 4; #544).
//!
//! C4 component: `ctapTranslator`
//!
//! In plain words: a HID device moves data in fixed-size reports, here 64 bytes each. A CTAP2
//! request is often longer, so the FIDO specification (CTAP 2.2, section 11.2) splits a message
//! into one *initialisation* report, which carries the command and the total length, and up to 128
//! *continuation* reports, numbered 0 to 127. Several programs may use the same key at once, so
//! each one first asks for a *channel* of its own (`CTAPHID_INIT`) and puts that channel id in
//! every report.
//!
//! [`Assembler`] keeps this state for one key. It answers `CTAPHID_INIT` and every framing error
//! itself and hands whole messages to its caller. It decides nothing about what a message asks for;
//! the request loop (#559) does that, through the Agent. It never reads the clock: the caller
//! passes the time in, so the 500 ms continuation timeout can be tested.

use std::fmt;
use std::time::{Duration, Instant};

/// The size of every HID report of the key.
pub const REPORT_LEN: usize = 64;
/// The longest message: 57 bytes in the initialisation report and 59 in each of 128
/// continuation reports.
pub const MAX_MESSAGE: usize = INIT_DATA + 128 * CONT_DATA;
/// The broadcast channel, on which only `CTAPHID_INIT` is allowed.
pub const BROADCAST: u32 = 0xFFFF_FFFF;

/// `CTAPHID_PING`: the key echoes the data.
pub const PING: u8 = 0x81;
/// `CTAPHID_MSG`: a U2F (CTAP1) message.
pub const MSG: u8 = 0x83;
/// `CTAPHID_LOCK`: reserve the key for one channel.
pub const LOCK: u8 = 0x84;
/// `CTAPHID_INIT`: allocate or reset a channel.
pub const INIT: u8 = 0x86;
/// `CTAPHID_WINK`: show the user which key this is.
pub const WINK: u8 = 0x88;
/// `CTAPHID_CBOR`: a CTAP2 request or answer.
pub const CBOR: u8 = 0x90;
/// `CTAPHID_CANCEL`: the browser gives up on its request.
pub const CANCEL: u8 = 0x91;
/// `CTAPHID_KEEPALIVE`: the key is still working on a request.
pub const KEEPALIVE: u8 = 0xBB;
/// `CTAPHID_ERROR`: a framing error; the one data byte is the code.
pub const ERROR: u8 = 0xBF;

/// The command is not known.
pub const ERR_INVALID_CMD: u8 = 0x01;
/// A parameter of the command is wrong.
pub const ERR_INVALID_PAR: u8 = 0x02;
/// The length is wrong for the command, or above [`MAX_MESSAGE`].
pub const ERR_INVALID_LEN: u8 = 0x03;
/// A continuation report came with the wrong sequence number.
pub const ERR_INVALID_SEQ: u8 = 0x04;
/// The next report of a message came too late.
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
/// Another channel's message is being assembled.
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
/// The channel was never allocated, or the command is not allowed on it.
pub const ERR_INVALID_CHANNEL: u8 = 0x0B;
/// Any other error; here, no channel id is left to hand out.
pub const ERR_OTHER: u8 = 0x7F;

/// Keep-alive status: the request is being processed.
pub const KEEPALIVE_PROCESSING: u8 = 1;
/// Keep-alive status: the key waits for the user.
pub const KEEPALIVE_UP_NEEDED: u8 = 2;

/// The longest time allowed between two reports of one message.
pub const CONTINUATION_TIMEOUT: Duration = Duration::from_millis(500);

/// Data bytes in an initialisation report: 64 minus CID (4), command (1) and length (2).
const INIT_DATA: usize = REPORT_LEN - 7;
/// Data bytes in a continuation report: 64 minus CID (4) and sequence number (1).
const CONT_DATA: usize = REPORT_LEN - 5;
/// Length of the `CTAPHID_INIT` nonce.
const NONCE_LEN: usize = 8;
/// CTAPHID protocol version in the `CTAPHID_INIT` answer.
const PROTOCOL_VERSION: u8 = 2;
/// Capabilities in the `CTAPHID_INIT` answer: WINK (0x01) and CBOR (0x04). Not NMSG (0x08): it
/// would say `CTAPHID_MSG` is not served, and #559 answers it `ERR_INVALID_CMD` instead.
const CAPABILITIES: u8 = 0x05;

/// What the caller does after [`Assembler::push`] or [`Assembler::expire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing to do: more reports are needed, or the report is ignored.
    Nothing,
    /// A whole message for the caller: PING, MSG, WINK, CBOR, LOCK or any other command.
    Request {
        /// The channel to answer on.
        cid: u32,
        /// The command byte, bit 7 set.
        cmd: u8,
        /// The message data.
        data: Vec<u8>,
    },
    /// The browser cancelled the request on this channel.
    Cancel {
        /// The channel whose request is cancelled.
        cid: u32,
    },
    /// Reports the framing answers by itself: an INIT answer or a CTAPHID error.
    Reply(Vec<[u8; REPORT_LEN]>),
}

/// [`frames`] was given more than [`MAX_MESSAGE`] bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a CTAPHID message holds at most {MAX_MESSAGE} bytes")
    }
}

impl std::error::Error for TooLong {}

/// A message of which some reports have arrived.
#[derive(Debug)]
struct Assembly {
    /// Its channel.
    cid: u32,
    /// Its command byte.
    cmd: u8,
    /// Its total length, from the initialisation report; at most [`MAX_MESSAGE`].
    len: usize,
    /// The bytes so far.
    data: Vec<u8>,
    /// The sequence number the next continuation report must carry.
    next_seq: u8,
    /// When the last report of it arrived.
    last: Instant,
}

/// The CTAPHID state of one key: the channels handed out and at most one message being assembled.
#[derive(Debug)]
pub struct Assembler {
    /// The next channel id to hand out. Ids count up, so every id from 1 to below this one is
    /// allocated and none repeats.
    next_cid: u32,
    /// The message being assembled, if any.
    pending: Option<Assembly>,
}

impl Default for Assembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Assembler {
    /// A key with no channel allocated.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_cid: 1,
            pending: None,
        }
    }

    /// A key whose next channel id is `next_cid`; for tests of the end of the id space.
    #[cfg(test)]
    fn starting_at(next_cid: u32) -> Self {
        Self {
            next_cid,
            pending: None,
        }
    }

    /// Whether `cid` was handed out by this key.
    fn allocated(&self, cid: u32) -> bool {
        cid != 0 && cid != BROADCAST && cid < self.next_cid
    }

    /// Takes one report the browser wrote and says what to do next.
    pub fn push(&mut self, report: &[u8; REPORT_LEN], now: Instant) -> Step {
        let cid = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        if report[4] & 0x80 == 0 {
            return self.continuation(cid, report, now);
        }
        let cmd = report[4];
        let len = usize::from(u16::from_be_bytes([report[5], report[6]]));
        let body = &report[7..];

        if cmd == INIT {
            return self.init(cid, len, body);
        }
        if !self.allocated(cid) {
            return reply(error(cid, ERR_INVALID_CHANNEL));
        }
        if cmd == CANCEL {
            if self.pending.as_ref().is_some_and(|p| p.cid == cid) {
                self.pending = None;
            }
            return Step::Cancel { cid };
        }
        if let Some(p) = &self.pending {
            if now.duration_since(p.last) > CONTINUATION_TIMEOUT {
                // The earlier message is dead; its channel learns of it through expire().
                self.pending = None;
            } else if p.cid == cid {
                // A new message on the channel whose message is not complete yet.
                self.pending = None;
                return reply(error(cid, ERR_INVALID_SEQ));
            } else {
                return reply(error(cid, ERR_CHANNEL_BUSY));
            }
        }
        if len > MAX_MESSAGE {
            return reply(error(cid, ERR_INVALID_LEN));
        }
        if len <= INIT_DATA {
            return Step::Request {
                cid,
                cmd,
                data: body[..len].to_vec(),
            };
        }
        let mut data = Vec::with_capacity(len);
        data.extend_from_slice(body);
        self.pending = Some(Assembly {
            cid,
            cmd,
            len,
            data,
            next_seq: 0,
            last: now,
        });
        Step::Nothing
    }

    /// Handles `CTAPHID_INIT` on channel `cid` with `len` data bytes.
    fn init(&mut self, cid: u32, len: usize, body: &[u8]) -> Step {
        if cid != BROADCAST && !self.allocated(cid) {
            return reply(error(cid, ERR_INVALID_CHANNEL));
        }
        if len != NONCE_LEN {
            return reply(error(cid, ERR_INVALID_LEN));
        }
        let channel = if cid == BROADCAST {
            if self.next_cid == BROADCAST {
                return reply(error(cid, ERR_OTHER));
            }
            let new = self.next_cid;
            self.next_cid += 1;
            new
        } else {
            if self.pending.as_ref().is_some_and(|p| p.cid == cid) {
                self.pending = None;
            }
            cid
        };
        let mut answer = Vec::with_capacity(17);
        answer.extend_from_slice(&body[..NONCE_LEN]);
        answer.extend_from_slice(&channel.to_be_bytes());
        answer.extend_from_slice(&[PROTOCOL_VERSION, 0, 0, 0, CAPABILITIES]);
        match frames(cid, INIT, &answer) {
            Ok(reports) => Step::Reply(reports),
            // 17 bytes always fit; fail closed all the same.
            Err(TooLong) => reply(error(cid, ERR_OTHER)),
        }
    }

    /// Handles a continuation report with sequence number `report[4]`.
    fn continuation(&mut self, cid: u32, report: &[u8; REPORT_LEN], now: Instant) -> Step {
        let Some(p) = self.pending.as_mut().filter(|p| p.cid == cid) else {
            return Step::Nothing;
        };
        if now.duration_since(p.last) > CONTINUATION_TIMEOUT {
            self.pending = None;
            return reply(error(cid, ERR_MSG_TIMEOUT));
        }
        if report[4] != p.next_seq {
            self.pending = None;
            return reply(error(cid, ERR_INVALID_SEQ));
        }
        let take = (p.len - p.data.len()).min(CONT_DATA);
        p.data.extend_from_slice(&report[5..5 + take]);
        p.next_seq += 1;
        p.last = now;
        if p.data.len() < p.len {
            return Step::Nothing;
        }
        match self.pending.take() {
            Some(done) => Step::Request {
                cid: done.cid,
                cmd: done.cmd,
                data: done.data,
            },
            None => Step::Nothing,
        }
    }

    /// The `ERR_MSG_TIMEOUT` error for a message whose next report is more than 500 ms late, which
    /// is then dropped; otherwise [`Step::Nothing`].
    pub fn expire(&mut self, now: Instant) -> Step {
        match &self.pending {
            Some(p) if now.duration_since(p.last) > CONTINUATION_TIMEOUT => {
                let cid = p.cid;
                self.pending = None;
                reply(error(cid, ERR_MSG_TIMEOUT))
            }
            _ => Step::Nothing,
        }
    }
}

/// A reply of one report.
fn reply(report: [u8; REPORT_LEN]) -> Step {
    Step::Reply(vec![report])
}

/// Cuts a message into reports: one initialisation report and as many continuation reports as
/// the length needs. `cmd` is sent as given, with bit 7 set.
///
/// # Errors
///
/// [`TooLong`] when `data` is longer than [`MAX_MESSAGE`].
pub fn frames(cid: u32, cmd: u8, data: &[u8]) -> Result<Vec<[u8; REPORT_LEN]>, TooLong> {
    let len = u16::try_from(data.len()).map_err(|_| TooLong)?;
    if data.len() > MAX_MESSAGE {
        return Err(TooLong);
    }
    let first_len = data.len().min(INIT_DATA);
    let mut first = [0u8; REPORT_LEN];
    first[..4].copy_from_slice(&cid.to_be_bytes());
    first[4] = cmd | 0x80;
    first[5..7].copy_from_slice(&len.to_be_bytes());
    first[7..7 + first_len].copy_from_slice(&data[..first_len]);
    let mut reports = vec![first];
    for (seq, chunk) in (0u8..).zip(data[first_len..].chunks(CONT_DATA)) {
        let mut r = [0u8; REPORT_LEN];
        r[..4].copy_from_slice(&cid.to_be_bytes());
        r[4] = seq;
        r[5..5 + chunk.len()].copy_from_slice(chunk);
        reports.push(r);
    }
    Ok(reports)
}

/// One initialisation report carrying a one-byte message.
fn one_byte(cid: u32, cmd: u8, byte: u8) -> [u8; REPORT_LEN] {
    let mut r = [0u8; REPORT_LEN];
    r[..4].copy_from_slice(&cid.to_be_bytes());
    r[4] = cmd;
    r[5..7].copy_from_slice(&1u16.to_be_bytes());
    r[7] = byte;
    r
}

/// The `CTAPHID_ERROR` report with `code` on channel `cid`.
#[must_use]
pub fn error(cid: u32, code: u8) -> [u8; REPORT_LEN] {
    one_byte(cid, ERROR, code)
}

/// The `CTAPHID_KEEPALIVE` report with `status` on channel `cid`.
#[must_use]
pub fn keepalive(cid: u32, status: u8) -> [u8; REPORT_LEN] {
    one_byte(cid, KEEPALIVE, status)
}

#[cfg(test)]
mod tests;
