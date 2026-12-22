use std::thread::JoinHandle;
use std::time::Instant;

use super::*;

/// A unit that records its calls.
struct FakeUnit {
    starts: bool,
    calls: Mutex<Vec<(&'static str, u32)>>,
}

impl WindowUnit for FakeUnit {
    fn start(&self, uid: u32) -> bool {
        self.calls.lock().unwrap().push(("start", uid));
        self.starts
    }

    fn stop(&self, uid: u32) {
        self.calls.lock().unwrap().push(("stop", uid));
    }
}

/// A presence check over a fake unit.
struct Rig {
    desk: Arc<Desk>,
    unit: Arc<FakeUnit>,
    presence: Arc<WindowPresence>,
}

type Asked = JoinHandle<Result<Gesture, NoGesture>>;

impl Rig {
    fn new(starts: bool) -> Self {
        let desk = Arc::new(Desk::default());
        let unit = Arc::new(FakeUnit {
            starts,
            calls: Mutex::default(),
        });
        let presence = Arc::new(WindowPresence::new(
            Arc::clone(&desk),
            Arc::clone(&unit) as Arc<dyn WindowUnit>,
            Arc::new(|uid| uid == 1000),
        ));
        Self {
            desk,
            unit,
            presence,
        }
    }

    /// Asks on a thread and returns once the request waits for the window.
    fn ask(&self, uid: u32, rp_id: &'static str, cancel: &Cancel) -> (Waiting, Asked) {
        let (presence, cancel) = (Arc::clone(&self.presence), cancel.clone());
        let asked = std::thread::spawn(move || presence.ask(uid, rp_id, &cancel));
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match self.desk.waiting(uid) {
                Some(waiting) if waiting.rp_id == rp_id => return (waiting, asked),
                _ => assert!(Instant::now() < until, "the request never waited"),
            }
            std::thread::yield_now();
        }
    }

    fn calls(&self) -> Vec<(&'static str, u32)> {
        self.unit.calls.lock().unwrap().clone()
    }
}

#[test]
fn one_request_starts_the_window_takes_one_gesture_and_stops_it() {
    let rig = Rig::new(true);
    assert!(rig.desk.waiting_uids().is_empty());
    let (waiting, asked) = rig.ask(1000, "example.org", &Cancel::default());
    assert_eq!(rig.desk.waiting_uids(), BTreeSet::from([1000]));
    rig.desk
        .answer(1000, waiting.request, Ok(Gesture::Match))
        .unwrap();
    assert!(matches!(asked.join().unwrap(), Ok(Gesture::Match)));
    assert_eq!(rig.calls(), [("start", 1000), ("stop", 1000)]);
    assert!(rig.desk.waiting_uids().is_empty());
}

#[test]
fn the_persons_refusal_ends_the_request_without_a_gesture() {
    let rig = Rig::new(true);
    let (waiting, asked) = rig.ask(1000, "example.org", &Cancel::default());
    rig.desk
        .answer(1000, waiting.request, Err(NoGesture::Refused))
        .unwrap();
    assert!(matches!(asked.join().unwrap(), Err(NoGesture::Refused)));
    assert_eq!(rig.calls(), [("start", 1000), ("stop", 1000)]);
}

#[test]
fn a_second_gesture_for_one_request_is_refused() {
    let desk = Desk::default();
    let (request, receiver) = desk.put(1000, "example.org");
    desk.answer(1000, request, Err(NoGesture::Refused)).unwrap();
    // The first answer has not been read yet, and still it is the only one.
    assert_eq!(
        desk.answer(1000, request, Ok(Gesture::Match)),
        Err(ApiError::Denied)
    );
    assert!(desk.waiting_uids().is_empty());
    assert!(matches!(receiver.recv(), Ok(Err(NoGesture::Refused))));
    assert!(receiver.recv().is_err());
}

#[test]
fn a_gesture_for_an_ended_request_is_refused() {
    let rig = Rig::new(true);
    let cancel = Cancel::default();
    let (ended, asked) = rig.ask(1000, "example.org", &cancel);
    cancel.fire();
    assert!(asked.join().unwrap().is_err());
    assert_eq!(
        rig.desk.answer(1000, ended.request, Ok(Gesture::Match)),
        Err(ApiError::Denied)
    );

    // Nor does it count for the next request, not even for the same website.
    let (waiting, asked) = rig.ask(1000, "example.org", &Cancel::default());
    assert_ne!(waiting.request, ended.request);
    assert_eq!(
        rig.desk.answer(1000, ended.request, Ok(Gesture::Match)),
        Err(ApiError::Denied)
    );
    assert_eq!(rig.desk.waiting(1000), Some(waiting.clone()));
    rig.desk
        .answer(1000, waiting.request, Ok(Gesture::Match))
        .unwrap();
    assert!(asked.join().unwrap().is_ok());
}

#[test]
fn a_gesture_for_another_users_request_is_refused() {
    let desk = Desk::default();
    let (first, _first) = desk.put(1000, "example.org");
    let (second, _second) = desk.put(1001, "example.org");
    assert_ne!(first, second);
    for (uid, request) in [(1000, second), (1001, first), (1002, first)] {
        assert_eq!(
            desk.answer(uid, request, Ok(Gesture::Match)),
            Err(ApiError::Denied)
        );
    }
    assert_eq!(desk.waiting_uids(), BTreeSet::from([1000, 1001]));
}

#[test]
fn a_window_that_does_not_start_refuses_the_request() {
    let rig = Rig::new(false);
    let answer = rig.presence.ask(1000, "example.org", &Cancel::default());
    assert!(matches!(answer, Err(NoGesture::Refused)));
    assert!(rig.desk.waiting_uids().is_empty());
}

#[test]
fn a_unit_that_panics_leaves_no_request_waiting() {
    struct Panics;
    impl WindowUnit for Panics {
        fn start(&self, _uid: u32) -> bool {
            panic!("on purpose");
        }
        fn stop(&self, _uid: u32) {}
    }
    let desk = Arc::new(Desk::default());
    let presence = WindowPresence::new(Arc::clone(&desk), Arc::new(Panics), Arc::new(|_| true));
    let (done, ended) = channel();
    std::thread::spawn(move || {
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            presence
                .ask(1000, "example.org", &Cancel::default())
                .is_ok()
        }));
        done.send(ran.is_err())
    });
    assert_eq!(ended.recv_timeout(Duration::from_secs(10)), Ok(true));
    assert!(desk.waiting_uids().is_empty());
}

#[test]
fn a_cancelled_request_stops_the_window_and_takes_no_gesture() {
    let rig = Rig::new(true);
    let cancel = Cancel::default();
    let (waiting, asked) = rig.ask(1000, "example.org", &cancel);
    cancel.fire();
    // Whether this gesture comes before or after the request has ended, it is not used.
    let _ = rig.desk.answer(1000, waiting.request, Ok(Gesture::Match));
    assert!(matches!(asked.join().unwrap(), Err(NoGesture::Cancelled)));
    assert_eq!(rig.calls(), [("start", 1000), ("stop", 1000)]);

    // A request that is cancelled before it is shown starts no window.
    let answer = rig.presence.ask(1000, "example.org", &cancel);
    assert!(matches!(answer, Err(NoGesture::Cancelled)));
    assert_eq!(rig.calls().len(), 2);
}

#[test]
fn a_newer_request_takes_over_and_keeps_its_window() {
    let rig = Rig::new(true);
    let (_, old) = rig.ask(1000, "old.example", &Cancel::default());
    let (new, asked) = rig.ask(1000, "new.example", &Cancel::default());
    // The old request has ended completely, and has not stopped the window of the new one.
    assert!(matches!(old.join().unwrap(), Err(NoGesture::Cancelled)));
    assert_eq!(rig.calls(), [("start", 1000), ("start", 1000)]);
    assert_eq!(rig.desk.waiting(1000), Some(new.clone()));
    rig.desk
        .answer(1000, new.request, Ok(Gesture::Match))
        .unwrap();
    assert!(asked.join().unwrap().is_ok());
    assert_eq!(rig.calls().last(), Some(&("stop", 1000)));
}

#[test]
fn the_key_offers_verification_only_to_a_user_with_a_pin() {
    let rig = Rig::new(true);
    assert!(rig.presence.can_verify(1000));
    assert!(!rig.presence.can_verify(1001));
}
