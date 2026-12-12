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

// Keys with runners (#578), on a fake `/dev/uhid` whose files can cross threads.

mod with_runners {
    use std::io::{self, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use linuxhello_dbus::ctap_status::WAITS_FOR_USER;

    use crate::ctap2::GET_INFO;
    use crate::ctaphid::{self, BROADCAST, CBOR, INIT, KEEPALIVE, KEEPALIVE_UP_NEEDED, REPORT_LEN};
    use crate::requests::RequestNumbers;
    use crate::runner::tests::{get_assertion, output, stop_record, wait_for, Call, Fake};
    use crate::runner::Input;
    use crate::{destroy_event, uhid, Keys, Split, Uhid};

    /// What the fake saw for one opened file: every write of either half, in order.
    struct File {
        writes: Mutex<Vec<Vec<u8>>>,
        /// The kernel's side of the file: what a read returns, one record per send.
        kernel: Mutex<Sender<Vec<u8>>>,
        /// Taken by the reader half.
        records: Mutex<Option<Receiver<Vec<u8>>>>,
        closed: AtomicBool,
        reader_gone: AtomicBool,
    }

    impl File {
        fn writes(&self) -> Vec<Vec<u8>> {
            self.writes.lock().expect("lock").clone()
        }

        /// Writes the message `cmd`/`data` on channel `cid` to the key, as a browser would.
        fn send(&self, cid: u32, cmd: u8, data: &[u8]) {
            for report in ctaphid::frames(cid, cmd, data).expect("fits") {
                self.kernel
                    .lock()
                    .expect("lock")
                    .send(output(&report))
                    .expect("reader is up");
            }
        }

        /// The reports the key sent back, from its `UHID_INPUT2` records.
        fn reports(&self) -> Vec<[u8; REPORT_LEN]> {
            let empty = uhid::input2(&[0; REPORT_LEN]);
            self.writes()
                .iter()
                .filter(|w| w.len() == empty.len() && w[..6] == empty[..6])
                .map(|w| {
                    let mut r = [0u8; REPORT_LEN];
                    r.copy_from_slice(&w[6..6 + REPORT_LEN]);
                    r
                })
                .collect()
        }

        /// The keep-alive statuses the key sent on channel `cid`.
        fn keepalives(&self, cid: u32) -> Vec<u8> {
            self.reports()
                .iter()
                .filter(|r| r[..4] == cid.to_be_bytes() && r[4] == KEEPALIVE)
                .map(|r| r[7])
                .collect()
        }

        /// Opens a channel with `CTAPHID_INIT` and returns its number.
        fn init(&self) -> u32 {
            let before = self.reports().len();
            self.send(BROADCAST, INIT, &[7; 8]);
            wait_for(|| self.reports().len() > before);
            let answer = self.reports()[before];
            assert_eq!(answer[..4], BROADCAST.to_be_bytes());
            assert_eq!(answer[4], INIT);
            assert_eq!(answer[7..15], [7; 8], "the nonce comes back");
            u32::from_be_bytes([answer[15], answer[16], answer[17], answer[18]])
        }
    }

    #[derive(Clone, Default)]
    struct SharedUhid {
        files: Arc<Mutex<Vec<Arc<File>>>>,
        fail_split: Arc<AtomicBool>,
    }

    impl SharedUhid {
        fn file(&self, i: usize) -> Arc<File> {
            Arc::clone(&self.files.lock().expect("lock")[i])
        }
    }

    /// One half that writes, or the file Keys keeps.
    struct Writer {
        file: Arc<File>,
        /// Only the file Keys keeps marks the file closed when dropped.
        main: bool,
    }

    impl Write for Writer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.file.writes.lock().expect("lock").push(buf.to_vec());
            if buf == destroy_event().as_slice() {
                // What the kernel does: the device's driver stops, and the file gets UHID_STOP.
                let _ = self.file.kernel.lock().expect("lock").send(stop_record());
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for Writer {
        fn drop(&mut self) {
            if self.main {
                self.file.closed.store(true, Ordering::SeqCst);
            }
        }
    }

    struct Reader {
        file: Arc<File>,
        records: Receiver<Vec<u8>>,
    }

    impl Read for Reader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.records.recv() {
                Ok(record) => {
                    buf[..record.len()].copy_from_slice(&record);
                    Ok(record.len())
                }
                Err(_) => Ok(0),
            }
        }
    }

    impl Drop for Reader {
        fn drop(&mut self) {
            self.file.reader_gone.store(true, Ordering::SeqCst);
        }
    }

    impl Split for Writer {
        type Reader = Reader;
        type Writer = Writer;
        fn split(&self) -> io::Result<(Reader, Writer)> {
            let Some(records) = self.file.records.lock().expect("lock").take() else {
                return Err(io::Error::other("cannot split"));
            };
            Ok((
                Reader {
                    file: Arc::clone(&self.file),
                    records,
                },
                Writer {
                    file: Arc::clone(&self.file),
                    main: false,
                },
            ))
        }
    }

    impl Uhid for SharedUhid {
        type Device = Writer;
        fn open(&self) -> io::Result<Writer> {
            let (kernel, records) = mpsc::channel();
            let records = (!self.fail_split.load(Ordering::SeqCst)).then_some(records);
            let file = Arc::new(File {
                writes: Mutex::new(Vec::new()),
                kernel: Mutex::new(kernel),
                records: Mutex::new(records),
                closed: AtomicBool::new(false),
                reader_gone: AtomicBool::new(false),
            });
            self.files.lock().expect("lock").push(Arc::clone(&file));
            Ok(Writer { file, main: true })
        }
    }

    fn keys(agent: &Arc<Fake>) -> (Keys<SharedUhid>, SharedUhid) {
        let uhid = SharedUhid::default();
        let keys = Keys::with_runners(
            uhid.clone(),
            Arc::clone(agent),
            Arc::new(RequestNumbers::default()),
        );
        (keys, uhid)
    }

    /// The sender of the runner of `uid`, to see when the runner has ended.
    fn runner_of(keys: &Keys<SharedUhid>, uid: u32) -> Sender<Input> {
        keys.runner(uid).expect("the key has a runner")
    }

    /// Waits until the runner behind `to` has ended: its receiver is gone.
    fn wait_ended(to: &Sender<Input>) {
        wait_for(|| {
            to.send(Input::Status {
                request: 0,
                status: 0,
            })
            .is_err()
        });
    }

    #[test]
    fn a_created_key_answers_a_ctaphid_init() {
        let (agent, _release) = Fake::new(false);
        let (mut keys, uhid) = keys(&agent);
        keys.create(1000).unwrap();
        assert_ne!(uhid.file(0).init(), BROADCAST);
    }

    #[test]
    fn two_keys_take_numbers_from_one_counter() {
        let (agent, release) = Fake::new(false);
        let (mut keys, uhid) = keys(&agent);
        keys.create(1000).unwrap();
        keys.create(1001).unwrap();
        let (a, b) = (uhid.file(0), uhid.file(1));
        let (ca, cb) = (a.init(), b.init());
        a.send(ca, CBOR, &[GET_INFO]);
        wait_for(|| agent.calls().len() == 1);
        b.send(cb, CBOR, &[GET_INFO]);
        wait_for(|| agent.calls().len() == 2);
        a.send(ca, CBOR, &get_assertion());
        wait_for(|| agent.calls().len() == 3);
        b.send(cb, CBOR, &get_assertion());
        wait_for(|| agent.calls().len() == 4);
        assert_eq!(
            agent.calls(),
            vec![
                Call::GetInfo(1000),
                Call::GetInfo(1001),
                Call::GetAssertion(1000, 3),
                Call::GetAssertion(1001, 4),
            ]
        );
        release.send(()).expect("fake waits");
    }

    #[test]
    fn a_status_reaches_the_key_that_owns_the_request() {
        let (agent, release) = Fake::new(false);
        let (mut keys, uhid) = keys(&agent);
        keys.create(1000).unwrap();
        keys.create(1001).unwrap();
        let (a, b) = (uhid.file(0), uhid.file(1));
        let (ca, cb) = (a.init(), b.init());
        a.send(ca, CBOR, &get_assertion());
        wait_for(|| agent.calls() == vec![Call::GetAssertion(1000, 1)]);
        keys.status(1, WAITS_FOR_USER);
        wait_for(|| a.keepalives(ca).contains(&KEEPALIVE_UP_NEEDED));
        thread::sleep(Duration::from_millis(250));
        assert!(b.keepalives(cb).is_empty(), "the other key sends nothing");
        release.send(()).expect("fake waits");
    }

    #[test]
    fn removing_a_key_stops_its_runner_before_the_destroy_event() {
        let (agent, _release) = Fake::new(false);
        let (mut keys, uhid) = keys(&agent);
        keys.create(1000).unwrap();
        let file = uhid.file(0);
        file.init();
        let to = runner_of(&keys, 1000);
        assert_eq!(keys.remove(1000), crate::Removed::Gone);
        wait_ended(&to);
        assert_eq!(file.writes().last(), Some(&destroy_event()));
        assert!(file.closed.load(Ordering::SeqCst));
        wait_for(|| file.reader_gone.load(Ordering::SeqCst));
        assert!(keys.uids().is_empty());
    }

    #[test]
    fn dropping_the_keys_stops_every_runner() {
        let (agent, _release) = Fake::new(false);
        let (mut keys, uhid) = keys(&agent);
        keys.create(1000).unwrap();
        keys.create(1001).unwrap();
        let runners = [runner_of(&keys, 1000), runner_of(&keys, 1001)];
        drop(keys);
        for (i, to) in runners.iter().enumerate() {
            wait_ended(to);
            let file = uhid.file(i);
            assert_eq!(file.writes().last(), Some(&destroy_event()));
            wait_for(|| file.reader_gone.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn a_key_whose_runner_cannot_start_is_removed_again() {
        let (agent, _release) = Fake::new(false);
        let (mut keys, uhid) = keys(&agent);
        uhid.fail_split.store(true, Ordering::SeqCst);
        assert!(matches!(keys.create(1000), Err(crate::Error::Write(_))));
        let file = uhid.file(0);
        assert_eq!(file.writes().last(), Some(&destroy_event()));
        assert!(file.closed.load(Ordering::SeqCst));
        assert!(keys.uids().is_empty());
    }
}
