//! The two `/dev/uhid` events a key's runner reads and writes: `UHID_OUTPUT`, a report a browser
//! wrote to the key, and `UHID_INPUT2`, a report the key sends back (#574).
//!
//! C4 component: `ctapTranslator`
//!
//! In plain words: the kernel and the helper talk through the key's open file of `/dev/uhid` in
//! fixed-size records, `struct uhid_event` of `include/uapi/linux/uhid.h`. Each starts with a
//! 4-byte type. When a browser writes a 64-byte report to the key, the helper reads a
//! `UHID_OUTPUT` record carrying it; to answer, the helper writes a `UHID_INPUT2` record. This
//! module reads the one and writes the other, as spike 0094 did. It also reads `UHID_STOP`, which
//! the kernel queues when the device goes away after `UHID_DESTROY` (#578): the key's reader ends
//! on it. And it reads `UHID_CLOSE`, which the kernel sends each time the last program that had the
//! key's hidraw node open closes it. The key stays, but nobody is left to receive an answer, so a
//! request that waits is cancelled (#736). Anything else the kernel sends (start, open) changes
//! nothing here, and a record of the wrong shape is dropped.

use crate::ctaphid::REPORT_LEN;

/// `UHID_STOP` in `enum uhid_event_type`.
const UHID_STOP: u32 = 3;
/// `UHID_CLOSE` in `enum uhid_event_type`.
const UHID_CLOSE: u32 = 5;
/// `UHID_OUTPUT` in `enum uhid_event_type`.
const UHID_OUTPUT: u32 = 6;
/// `UHID_INPUT2` in `enum uhid_event_type`.
const UHID_INPUT2: u32 = 12;
/// `UHID_DATA_MAX`: the size of the data field of both records.
const DATA_MAX: usize = 4096;
/// Offset of `data` in a `UHID_OUTPUT` record: after the type.
const DATA_AT: usize = 4;
/// Offset of `size` in a `UHID_OUTPUT` record: after `data`.
const SIZE_AT: usize = DATA_AT + DATA_MAX;
/// Length of a `UHID_INPUT2` record: type, `size` and `data`.
const INPUT2_LEN: usize = 4 + 2 + DATA_MAX;

/// The read buffer for one record, as in spike 0094; larger than any record.
pub const READ_LEN: usize = 4380;

/// What one record read from the key's file holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A 64-byte report the browser wrote.
    Output([u8; REPORT_LEN]),
    /// `UHID_STOP`: the device is going away; nothing more comes that matters.
    Stop,
    /// `UHID_CLOSE`: no program has the key open any more; the key stays.
    Close,
    /// Anything else, or a record of the wrong shape: nothing to do.
    Other,
}

/// Reads one record. `UHID_STOP` is [`Event::Stop`] and `UHID_CLOSE` is [`Event::Close`], whatever
/// follows the type. A report of 65 bytes that starts with report id 0, as hidraw passes it,
/// loses that byte; one of 64 bytes is taken as is; anything else is [`Event::Other`].
#[must_use]
pub fn parse(event: &[u8]) -> Event {
    let Some(kind) = event.get(..4) else {
        return Event::Other;
    };
    if kind == UHID_STOP.to_le_bytes() {
        return Event::Stop;
    }
    if kind == UHID_CLOSE.to_le_bytes() {
        return Event::Close;
    }
    if kind != UHID_OUTPUT.to_le_bytes() {
        return Event::Other;
    }
    let Some(size) = event.get(SIZE_AT..SIZE_AT + 2) else {
        return Event::Other;
    };
    let size = usize::from(u16::from_le_bytes([size[0], size[1]]));
    let data = &event[DATA_AT..DATA_AT + DATA_MAX];
    let report = match size {
        REPORT_LEN => &data[..REPORT_LEN],
        65 if data[0] == 0 => &data[1..=REPORT_LEN],
        _ => return Event::Other,
    };
    let mut out = [0u8; REPORT_LEN];
    out.copy_from_slice(report);
    Event::Output(out)
}

/// The `UHID_INPUT2` record that sends `report` to the browser.
#[must_use]
pub fn input2(report: &[u8; REPORT_LEN]) -> Vec<u8> {
    let mut e = vec![0u8; INPUT2_LEN];
    e[..4].copy_from_slice(&UHID_INPUT2.to_le_bytes());
    // 64 always fits in a u16.
    e[4..6].copy_from_slice(&(REPORT_LEN as u16).to_le_bytes());
    e[6..6 + REPORT_LEN].copy_from_slice(report);
    e
}

#[cfg(test)]
mod tests;
