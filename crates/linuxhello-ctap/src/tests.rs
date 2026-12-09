//! Tests of the event encoding and of [`Keys`], with a fake `/dev/uhid`.

use super::*;
use std::cell::RefCell;
use std::io;
use std::rc::Rc;

/// What the fake saw for one opened file.
#[derive(Default)]
struct Seen {
    /// Each `write` call's bytes, in order.
    writes: Vec<Vec<u8>>,
    /// Whether the file was dropped (closed).
    closed: bool,
}

/// A fake `/dev/uhid` that records every opened file.
#[derive(Default, Clone)]
struct FakeUhid {
    /// One entry per successful open.
    files: Rc<RefCell<Vec<Rc<RefCell<Seen>>>>>,
    /// When set, `open` fails.
    fail_open: Rc<RefCell<bool>>,
    /// When set, writes to files opened from now on fail.
    fail_write: Rc<RefCell<bool>>,
}

/// One opened file of [`FakeUhid`].
struct FakeDevice {
    /// Shared record of this file.
    seen: Rc<RefCell<Seen>>,
    /// Whether writes fail.
    fail_write: Rc<RefCell<bool>>,
}

impl io::Write for FakeDevice {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if *self.fail_write.borrow() {
            return Err(io::Error::other("write refused"));
        }
        self.seen.borrow_mut().writes.push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.seen.borrow_mut().closed = true;
    }
}

impl Uhid for FakeUhid {
    type Device = FakeDevice;
    fn open(&self) -> io::Result<FakeDevice> {
        if *self.fail_open.borrow() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let seen = Rc::new(RefCell::new(Seen::default()));
        self.files.borrow_mut().push(Rc::clone(&seen));
        Ok(FakeDevice {
            seen,
            fail_write: Rc::clone(&self.fail_write),
        })
    }
}

impl FakeUhid {
    fn opened(&self) -> usize {
        self.files.borrow().len()
    }
    fn file(&self, i: usize) -> Rc<RefCell<Seen>> {
        Rc::clone(&self.files.borrow()[i])
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn uniq_of(event: &[u8]) -> &[u8] {
    &event[196..260]
}

fn assert_field(field: &[u8], text: &str) {
    assert_eq!(&field[..text.len()], text.as_bytes());
    assert!(
        field[text.len()..].iter().all(|&b| b == 0),
        "only NULs after {text}"
    );
}

#[test]
fn create_writes_one_create2_event_of_4376_bytes() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    assert_eq!(keys.create(1000).unwrap(), Created::New);
    assert_eq!(fake.opened(), 1);
    let seen = fake.file(0);
    let seen = seen.borrow();
    assert_eq!(seen.writes.len(), 1);
    let event = &seen.writes[0];
    assert_eq!(event.len(), 4376);
    assert_eq!(u32_at(event, 0), 11);
    assert_eq!(event, &create2_event(1000));
    assert_field(&event[4..132], "Linux Hello security key");
    assert_field(&event[132..196], "");
}

#[test]
fn the_uniq_field_names_the_uid_and_nothing_else() {
    assert_field(uniq_of(&create2_event(1000)), "linuxhello-uid-1000");
}

#[test]
fn the_descriptor_is_the_fido_descriptor_and_rd_size_matches() {
    let fido: [u8; 34] = [
        0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75,
        0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95,
        0x40, 0x91, 0x02, 0xC0,
    ];
    let event = create2_event(1000);
    assert_eq!(u16_at(&event, 260), 34);
    assert_eq!(&event[280..314], &fido);
    assert!(event[314..].iter().all(|&b| b == 0));
}

#[test]
fn vendor_product_and_bus_are_as_tested_in_spike_0094() {
    let event = create2_event(1000);
    assert_eq!(u16_at(&event, 262), 3);
    assert_eq!(u32_at(&event, 264), 0x1209);
    assert_eq!(u32_at(&event, 268), 0xF1D0);
    assert_eq!(u32_at(&event, 272), 1);
    assert_eq!(u32_at(&event, 276), 0);
}

#[test]
fn a_second_create_for_the_same_uid_opens_nothing_and_writes_nothing() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    assert_eq!(keys.create(1000).unwrap(), Created::New);
    assert_eq!(keys.create(1000).unwrap(), Created::AlreadyThere);
    assert_eq!(fake.opened(), 1);
    assert_eq!(fake.file(0).borrow().writes.len(), 1);
    assert_eq!(keys.uids(), vec![1000]);
}

#[test]
fn two_uids_get_two_separate_files() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    keys.create(1000).unwrap();
    keys.create(1001).unwrap();
    assert_eq!(fake.opened(), 2);
    assert_field(
        uniq_of(&fake.file(0).borrow().writes[0]),
        "linuxhello-uid-1000",
    );
    assert_field(
        uniq_of(&fake.file(1).borrow().writes[0]),
        "linuxhello-uid-1001",
    );
    assert_eq!(keys.uids(), vec![1000, 1001]);
}

#[test]
fn remove_writes_destroy_and_closes_the_file() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    keys.create(1000).unwrap();
    keys.create(1001).unwrap();
    assert_eq!(keys.remove(1000), Removed::Gone);
    let first = fake.file(0);
    let first = first.borrow();
    assert_eq!(first.writes.len(), 2);
    assert_eq!(first.writes[1], destroy_event());
    assert_eq!(first.writes[1], vec![1, 0, 0, 0]);
    assert!(first.closed);
    assert!(!fake.file(1).borrow().closed);
    assert_eq!(keys.uids(), vec![1001]);
}

#[test]
fn remove_of_an_unknown_uid_does_nothing() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    keys.create(1000).unwrap();
    assert_eq!(keys.remove(1001), Removed::NotThere);
    assert_eq!(fake.opened(), 1);
    assert_eq!(fake.file(0).borrow().writes.len(), 1);
    assert!(!fake.file(0).borrow().closed);
    assert_eq!(keys.uids(), vec![1000]);
}

#[test]
fn a_failed_destroy_write_still_closes_the_file() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    keys.create(1000).unwrap();
    *fake.fail_write.borrow_mut() = true;
    assert_eq!(keys.remove(1000), Removed::Gone);
    assert!(fake.file(0).borrow().closed);
    assert!(keys.uids().is_empty());
}

#[test]
fn a_failed_open_leaves_no_entry_for_the_uid() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    *fake.fail_open.borrow_mut() = true;
    assert!(matches!(keys.create(1000), Err(Error::Open(_))));
    assert!(keys.uids().is_empty());
    *fake.fail_open.borrow_mut() = false;
    assert_eq!(keys.create(1000).unwrap(), Created::New);
}

#[test]
fn a_failed_create_write_closes_the_file_and_leaves_no_entry() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    *fake.fail_write.borrow_mut() = true;
    assert!(matches!(keys.create(1000), Err(Error::Write(_))));
    assert!(fake.file(0).borrow().closed);
    assert!(keys.uids().is_empty());
}

#[test]
fn dropping_keys_closes_every_file() {
    let fake = FakeUhid::default();
    let mut keys = Keys::new(fake.clone());
    keys.create(1000).unwrap();
    keys.create(1001).unwrap();
    drop(keys);
    assert!(fake.file(0).borrow().closed);
    assert!(fake.file(1).borrow().closed);
}

#[test]
fn uid_zero_and_u32_max_encode_in_decimal() {
    assert_field(uniq_of(&create2_event(0)), "linuxhello-uid-0");
    assert_field(
        uniq_of(&create2_event(u32::MAX)),
        "linuxhello-uid-4294967295",
    );
}
