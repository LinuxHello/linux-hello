use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ciborium::Value as C;
use linuxhello_dbus::ctap_status::WAITS_FOR_USER;
use zbus::OwnedVariant;

use super::*;
use crate::ctap2::{self, GET_ASSERTION, GET_INFO};
use crate::ctaphid::{
    self, BROADCAST, CANCEL, CBOR, ERROR, ERR_CHANNEL_BUSY, INIT, KEEPALIVE, KEEPALIVE_PROCESSING,
    KEEPALIVE_UP_NEEDED, REPORT_LEN,
};
use crate::requests::RequestNumbers;
use crate::uhid::{self, Event};

/// The uid of the key under test.
const UID: u32 = 1000;
/// The channel the first `CTAPHID_INIT` hands out.
const CID: u32 = 1;

/// One call the fake Agent got.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Call {
    GetInfo(u32),
    MakeCredential(u32, u32),
    GetAssertion(u32, u32),
    Cancel(u32, u32),
}

/// A fake Agent: records its calls, answers get-info with an empty map or a refusal, and holds a
/// get-assertion until `release` is sent.
pub(crate) struct Fake {
    calls: Mutex<Vec<Call>>,
    refuse: bool,
    release: Mutex<Option<Receiver<()>>>,
}

impl Fake {
    pub(crate) fn new(refuse: bool) -> (Arc<Self>, Sender<()>) {
        let (release, wait) = mpsc::channel();
        let fake = Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            refuse,
            release: Mutex::new(Some(wait)),
        });
        (fake, release)
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("lock").clone()
    }
}

impl Agent for Fake {
    fn get_info(&self, uid: u32) -> Result<HashMap<String, OwnedVariant>, CallFailed> {
        self.calls.lock().expect("lock").push(Call::GetInfo(uid));
        if self.refuse {
            Err(CallFailed)
        } else {
            Ok(HashMap::new())
        }
    }

    fn make_credential(
        &self,
        uid: u32,
        request: u32,
        _params: &ctap2::Params,
    ) -> Result<(u8, HashMap<String, OwnedVariant>), CallFailed> {
        self.calls
            .lock()
            .expect("lock")
            .push(Call::MakeCredential(uid, request));
        Err(CallFailed)
    }

    fn get_assertion(
        &self,
        uid: u32,
        request: u32,
        _params: &ctap2::Params,
    ) -> Result<(u8, HashMap<String, OwnedVariant>), CallFailed> {
        self.calls
            .lock()
            .expect("lock")
            .push(Call::GetAssertion(uid, request));
        let wait = self.release.lock().expect("lock").take();
        if let Some(wait) = wait {
            let _ = wait.recv();
        }
        Err(CallFailed)
    }

    fn cancel(&self, uid: u32, request: u32) {
        self.calls
            .lock()
            .expect("lock")
            .push(Call::Cancel(uid, request));
    }
}

/// The key's device as the runner sees it: everything written lands here.
#[derive(Clone, Default)]
struct Device(Arc<Mutex<Vec<u8>>>);

impl Write for Device {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Device {
    /// The reports written so far, from their `UHID_INPUT2` records.
    fn reports(&self) -> Vec<[u8; REPORT_LEN]> {
        let bytes = self.0.lock().expect("lock").clone();
        let empty = uhid::input2(&[0; REPORT_LEN]);
        assert_eq!(bytes.len() % empty.len(), 0, "whole records only");
        bytes
            .chunks(empty.len())
            .map(|record| {
                assert_eq!(record[..6], empty[..6], "a UHID_INPUT2 record of 64 bytes");
                let mut r = [0u8; REPORT_LEN];
                r.copy_from_slice(&record[6..6 + REPORT_LEN]);
                r
            })
            .collect()
    }

    /// The keep-alive statuses written so far on channel `cid`.
    fn keepalives(&self, cid: u32) -> Vec<u8> {
        self.reports()
            .iter()
            .filter(|r| r[..4] == cid.to_be_bytes() && r[4] == KEEPALIVE)
            .map(|r| r[7])
            .collect()
    }
}

/// A `UHID_OUTPUT` record carrying `report`, as hidraw passes it: report id 0 first.
pub(crate) fn output(report: &[u8; REPORT_LEN]) -> Vec<u8> {
    let mut e = vec![0u8; uhid::READ_LEN];
    e[..4].copy_from_slice(&6u32.to_le_bytes());
    e[5..5 + REPORT_LEN].copy_from_slice(report);
    e[4100..4102].copy_from_slice(&65u16.to_le_bytes());
    assert_eq!(uhid::parse(&e), Event::Output(*report));
    e
}

/// A running key: its input channel, its device, and the runner's thread.
struct Running {
    to: Sender<Input>,
    device: Device,
    thread: JoinHandle<()>,
}

/// Starts a runner for `UID` and opens channel `CID` on it.
fn start(agent: Arc<Fake>) -> Running {
    start_sharing(UID, agent, Arc::new(RequestNumbers::default()))
}

/// Starts a runner for `uid` on `numbers` and opens channel `CID` on it.
fn start_sharing(uid: u32, agent: Arc<Fake>, numbers: Arc<RequestNumbers>) -> Running {
    let (to, inputs) = mpsc::channel();
    let device = Device::default();
    let me = to.clone();
    let writer = device.clone();
    let thread = thread::spawn(move || run_key(uid, writer, agent, numbers, inputs, me));
    let running = Running { to, device, thread };
    send(&running, BROADCAST, INIT, &[0; 8]);
    wait_for(|| !running.device.reports().is_empty());
    running
}

/// Writes the message `cmd`/`data` on channel `cid` to the key.
fn send(running: &Running, cid: u32, cmd: u8, data: &[u8]) {
    for report in ctaphid::frames(cid, cmd, data).expect("fits") {
        running
            .to
            .send(Input::Event(output(&report)))
            .expect("runner is up");
    }
}

/// Waits up to two seconds for `done`.
pub(crate) fn wait_for(done: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(2);
    while !done() {
        assert!(Instant::now() < until, "timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

/// A CTAP2 getAssertion message.
pub(crate) fn get_assertion() -> Vec<u8> {
    let body = C::Map(vec![
        (C::from(1), C::Text("example.com".into())),
        (C::from(2), C::Bytes(vec![1; 32])),
    ]);
    let mut out = vec![GET_ASSERTION];
    ciborium::ser::into_writer(&body, &mut out).expect("encodes");
    out
}

/// Stops the runner and waits for its thread.
fn stop(running: Running) {
    running.to.send(Input::Stop).expect("runner is up");
    running.thread.join().expect("runner did not panic");
}

#[test]
fn get_info_from_the_device_calls_the_agent_for_the_keys_uid_and_writes_its_answer() {
    let (agent, _release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    let before = running.device.reports().len();
    send(&running, CID, CBOR, &[GET_INFO]);
    let answer = ctap2::encode_info(&HashMap::new()).unwrap_or_else(|status| vec![status]);
    let expected = ctaphid::frames(CID, CBOR, &answer).expect("fits");
    wait_for(|| running.device.reports().len() >= before + expected.len());
    assert_eq!(running.device.reports()[before..], expected[..]);
    assert_eq!(agent.calls(), vec![Call::GetInfo(UID)]);
    stop(running);
}

#[test]
fn a_refused_call_writes_0x7f() {
    let (agent, _release) = Fake::new(true);
    let running = start(agent);
    let before = running.device.reports().len();
    send(&running, CID, CBOR, &[GET_INFO]);
    let expected = ctaphid::frames(CID, CBOR, &[0x7F]).expect("fits");
    wait_for(|| running.device.reports().len() > before);
    assert_eq!(running.device.reports()[before..], expected[..]);
    stop(running);
}

#[test]
fn a_pending_call_sends_processing_keepalives() {
    let (agent, release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    send(&running, CID, CBOR, &get_assertion());
    thread::sleep(Duration::from_millis(350));
    let statuses = running.device.keepalives(CID);
    assert!(statuses.len() >= 2, "{statuses:?}");
    assert!(statuses.iter().all(|&s| s == KEEPALIVE_PROCESSING));
    assert_eq!(agent.calls(), vec![Call::GetAssertion(UID, 1)]);
    release.send(()).expect("fake waits");
    stop(running);
}

#[test]
fn after_ctap_status_the_keepalives_say_user_presence_needed() {
    let (agent, release) = Fake::new(false);
    let running = start(agent);
    send(&running, CID, CBOR, &get_assertion());
    wait_for(|| !running.device.keepalives(CID).is_empty());
    running
        .to
        .send(Input::Status {
            request: 1,
            status: WAITS_FOR_USER,
        })
        .expect("runner is up");
    let seen = running.device.keepalives(CID).len();
    wait_for(|| running.device.keepalives(CID).len() >= seen + 2);
    assert_eq!(
        running.device.keepalives(CID).last(),
        Some(&KEEPALIVE_UP_NEEDED)
    );
    release.send(()).expect("fake waits");
    stop(running);
}

#[test]
fn a_browser_cancel_calls_ctap_cancel_once() {
    let (agent, release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    send(&running, CID, CBOR, &get_assertion());
    send(&running, CID, CANCEL, &[]);
    send(&running, CID, CANCEL, &[]);
    wait_for(|| agent.calls().contains(&Call::Cancel(UID, 1)));
    thread::sleep(Duration::from_millis(100));
    let cancels = agent
        .calls()
        .iter()
        .filter(|c| matches!(c, Call::Cancel(..)))
        .count();
    assert_eq!(cancels, 1);
    release.send(()).expect("fake waits");
    stop(running);
}

/// #736: a browser that quits sends no cancel, but the kernel says that it closed the key.
#[test]
fn a_request_ends_when_the_last_program_closes_the_key() {
    let (agent, release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    send(&running, CID, CBOR, &get_assertion());
    wait_for(|| !agent.calls().is_empty());
    running
        .to
        .send(Input::Event(close_record()))
        .expect("runner is up");
    wait_for(|| agent.calls().contains(&Call::Cancel(UID, 1)));
    release.send(()).expect("fake waits");
    stop(running);
}

#[test]
fn the_key_serves_the_next_browser_after_a_close() {
    let (agent, _release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    running
        .to
        .send(Input::Event(close_record()))
        .expect("runner is up");
    send(&running, CID, CBOR, &[GET_INFO]);
    wait_for(|| agent.calls() == vec![Call::GetInfo(UID)]);
    stop(running);
}

#[test]
fn a_second_request_while_one_is_pending_is_told_the_channel_is_busy() {
    let (agent, release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    send(&running, CID, CBOR, &get_assertion());
    wait_for(|| !agent.calls().is_empty());
    send(&running, CID, CBOR, &[GET_INFO]);
    let busy = ctaphid::error(CID, ERR_CHANNEL_BUSY);
    assert_eq!(busy[4], ERROR);
    wait_for(|| running.device.reports().contains(&busy));
    assert_eq!(agent.calls(), vec![Call::GetAssertion(UID, 1)]);
    release.send(()).expect("fake waits");
    stop(running);
}

#[test]
fn the_runner_ends_on_stop_and_when_its_senders_are_gone() {
    let (agent, _release) = Fake::new(false);
    stop(start(Arc::clone(&agent)));

    // Without Stop: dropping every sender ends it. The runner holds `me` itself, so run_key
    // is given a sender whose receiver is a different channel here.
    let (to, inputs) = mpsc::channel::<Input>();
    let (me, _unused) = mpsc::channel();
    let numbers = Arc::new(RequestNumbers::default());
    let thread = thread::spawn(move || run_key(UID, Device::default(), agent, numbers, inputs, me));
    drop(to);
    thread.join().expect("runner did not panic");
}

#[test]
fn read_events_passes_each_event_and_ends_at_end_of_file() {
    /// A device that returns one record per read, then end of file.
    struct Records(Vec<Vec<u8>>);
    impl Read for Records {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let record = self.0.remove(0);
            buf[..record.len()].copy_from_slice(&record);
            Ok(record.len())
        }
    }
    let first = output(&[1; REPORT_LEN]);
    let second = vec![2u8; 8];
    let (to, from) = mpsc::channel();
    read_events(Records(vec![first.clone(), second.clone()]), to.clone());
    drop(to);
    let got: Vec<Vec<u8>> = from
        .iter()
        .map(|input| match input {
            Input::Event(bytes) => bytes,
            other => panic!("not an event: {other:?}"),
        })
        .collect();
    assert_eq!(got, vec![first, second]);
}

#[test]
fn two_runners_sharing_numbers_call_the_agent_with_different_numbers() {
    let (agent, release) = Fake::new(false);
    let numbers = Arc::new(RequestNumbers::default());
    let first = start_sharing(UID, Arc::clone(&agent), Arc::clone(&numbers));
    let second = start_sharing(UID + 1, Arc::clone(&agent), numbers);
    send(&first, CID, CBOR, &get_assertion());
    wait_for(|| agent.calls().len() == 1);
    send(&second, CID, CBOR, &[GET_INFO]);
    wait_for(|| agent.calls().len() == 2);
    // Get-info takes number 2 without passing it to the Agent; the second key's next request
    // shows that neither 1 nor 2 is used again.
    send(&second, CID, CBOR, &get_assertion());
    wait_for(|| agent.calls().len() == 3);
    let calls = agent.calls();
    assert_eq!(calls[0], Call::GetAssertion(UID, 1));
    assert_eq!(calls[1], Call::GetInfo(UID + 1));
    assert_eq!(calls[2], Call::GetAssertion(UID + 1, 3));
    release.send(()).expect("fake waits");
    stop(first);
    stop(second);
}

/// A `UHID_STOP` record (type 3), as the kernel queues it when the device goes away.
pub(crate) fn stop_record() -> Vec<u8> {
    let mut e = vec![0u8; uhid::READ_LEN];
    e[..4].copy_from_slice(&3u32.to_le_bytes());
    e
}

/// A `UHID_CLOSE` record (type 5), as the kernel queues it when the last program that had the key's
/// hidraw node open closes it, while the key stays.
fn close_record() -> Vec<u8> {
    let mut e = vec![0u8; uhid::READ_LEN];
    e[..4].copy_from_slice(&5u32.to_le_bytes());
    e
}

#[test]
fn a_stop_event_parses_as_stop_and_a_close_does_not() {
    assert_eq!(uhid::parse(&stop_record()), Event::Stop);
    assert_eq!(uhid::parse(&3u32.to_le_bytes()), Event::Stop);
    // The key stays: a close must not end the reader.
    assert_eq!(uhid::parse(&close_record()), Event::Close);
}

#[test]
fn the_reader_ends_on_a_stop_event() {
    /// A device that returns one record per read and fails the test if read past the stop.
    struct Records(Vec<Vec<u8>>);
    impl Read for Records {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!self.0.is_empty(), "read after the stop event");
            let record = self.0.remove(0);
            buf[..record.len()].copy_from_slice(&record);
            Ok(record.len())
        }
    }
    let first = output(&[1; REPORT_LEN]);
    let (to, from) = mpsc::channel();
    read_events(Records(vec![first.clone(), stop_record()]), to.clone());
    drop(to);
    let got: Vec<Vec<u8>> = from
        .iter()
        .map(|input| match input {
            Input::Event(bytes) => bytes,
            other => panic!("not an event: {other:?}"),
        })
        .collect();
    assert_eq!(got, vec![first]);
}

#[test]
fn the_runner_ignores_a_stop_event_and_keeps_answering() {
    let (agent, _release) = Fake::new(false);
    let running = start(Arc::clone(&agent));
    running
        .to
        .send(Input::Event(stop_record()))
        .expect("runner is up");
    send(&running, CID, CBOR, &[GET_INFO]);
    wait_for(|| agent.calls() == vec![Call::GetInfo(UID)]);
    stop(running);
}
