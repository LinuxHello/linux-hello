//! Tests of the unlock state manager with a fake provider and a fake logind.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::audit::AuditSink;

/// What the fake provider does when asked to close.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Closes.
    Close,
    /// Fails.
    Fail,
    /// Never answers.
    Hang,
}

/// A fake provider: who holds an index, and every close it was asked for, in order.
struct FakeCloser {
    holders: Vec<u32>,
    behaviour: Behaviour,
    asked: Mutex<Vec<u32>>,
    /// Set by each close that returned, in order: what "returned" means for the caller.
    returned: Mutex<Vec<u32>>,
}

impl FakeCloser {
    fn new(holders: &[u32], behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            holders: holders.to_vec(),
            behaviour,
            asked: Mutex::new(Vec::new()),
            returned: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<u32> {
        self.asked.lock().unwrap().clone()
    }
}

impl Closer for FakeCloser {
    fn holders(&self) -> Vec<u32> {
        self.holders.clone()
    }

    fn close(&self, uid: u32) -> Result<(), CloseFault> {
        self.asked.lock().unwrap().push(uid);
        let answer = match self.behaviour {
            Behaviour::Close => Ok(()),
            Behaviour::Fail => Err(CloseFault),
            Behaviour::Hang => loop {
                std::thread::sleep(Duration::from_secs(60));
            },
        };
        std::thread::sleep(Duration::from_millis(20));
        self.returned.lock().unwrap().push(uid);
        answer
    }
}

/// A fake logind: the users it says have a session, or no answer.
struct FakeSessions(Option<Vec<u32>>);

impl Sessions for FakeSessions {
    fn users_with_sessions(&self) -> Option<Vec<u32>> {
        self.0.clone()
    }
}

/// Audit records, as their event word and reason.
#[derive(Clone, Default)]
struct Records(Arc<Mutex<Vec<(String, String)>>>);

impl AuditSink for Records {
    fn record(&self, event: &crate::audit::Event) {
        let fields = event.fields();
        let get = |name: &str| {
            fields
                .iter()
                .find(|(field, _)| *field == name)
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        };
        self.0
            .lock()
            .unwrap()
            .push((get("LH_EVENT"), get("LH_REASON")));
    }
}

impl Records {
    fn all(&self) -> Vec<(String, String)> {
        self.0.lock().unwrap().clone()
    }
}

fn manager(closer: &Arc<FakeCloser>, sessions: Option<Vec<u32>>, records: &Records) -> UnlockState {
    UnlockState::new(
        Arc::clone(closer) as Arc<dyn Closer>,
        Arc::new(FakeSessions(sessions)),
    )
    .with_audit(Arc::new(Audit::new(Box::new(records.clone()))))
    .with_limit(Duration::from_millis(500))
}

fn closed(uid: u32, cause: CloseCause) -> Closed {
    Closed {
        uid,
        cause,
        done: true,
    }
}

#[test]
fn unlock_ends_when_the_session_locks_or_the_user_logs_out() {
    let closer = FakeCloser::new(&[1000, 1001], Behaviour::Close);
    let records = Records::default();
    // User 1000 has logged out; 1001 is still logged in.
    let state = manager(&closer, Some(vec![1001]), &records);
    assert_eq!(
        state.handle(UnlockEvent::Locked { uid: Some(1000) }),
        vec![closed(1000, CloseCause::Lock)]
    );
    assert_eq!(
        closer.asked(),
        vec![1000],
        "only the user whose session locked"
    );
    assert_eq!(
        state.handle(UnlockEvent::SessionRemoved),
        vec![closed(1000, CloseCause::Logout)]
    );
    assert_eq!(
        records.all(),
        vec![
            ("window_closed".to_string(), "lock".to_string()),
            ("window_closed".to_string(), "logout".to_string()),
        ]
    );
}

#[test]
fn a_logout_with_another_session_left_keeps_the_window() {
    let closer = FakeCloser::new(&[1000], Behaviour::Close);
    let state = manager(&closer, Some(vec![1000]), &Records::default());
    assert_eq!(state.handle(UnlockEvent::SessionRemoved), Vec::new());
    assert!(closer.asked().is_empty());
}

#[test]
fn a_logout_closes_the_window_when_logind_does_not_answer() {
    let closer = FakeCloser::new(&[1000, 1001], Behaviour::Close);
    let state = manager(&closer, None, &Records::default());
    assert_eq!(
        state.handle(UnlockEvent::SessionRemoved),
        vec![
            closed(1000, CloseCause::Logout),
            closed(1001, CloseCause::Logout)
        ]
    );
}

#[test]
fn every_window_closes_before_suspend() {
    let closer = FakeCloser::new(&[1000, 1001, 1002], Behaviour::Close);
    let state = manager(&closer, Some(vec![1000]), &Records::default());
    let answer = state.handle(UnlockEvent::PrepareForSleep);
    // `handle` returns, and so the caller lets the machine sleep, only after every close returned.
    assert_eq!(*closer.returned.lock().unwrap(), vec![1000, 1001, 1002]);
    assert_eq!(
        answer,
        vec![
            closed(1000, CloseCause::Suspend),
            closed(1001, CloseCause::Suspend),
            closed(1002, CloseCause::Suspend)
        ]
    );
}

#[test]
fn a_stuck_provider_does_not_hold_up_suspend() {
    let closer = FakeCloser::new(&[1000, 1001], Behaviour::Hang);
    let records = Records::default();
    let state = manager(&closer, None, &records);
    let started = Instant::now();
    let answer = state.handle(UnlockEvent::PrepareForSleep);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(500), "{took:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert!(answer.iter().all(|close| !close.done), "{answer:?}");
    assert_eq!(
        records.all(),
        vec![
            ("window_not_closed".to_string(), "suspend".to_string()),
            ("window_not_closed".to_string(), "suspend".to_string()),
        ]
    );
    // The default limit ends before logind's own five seconds.
    assert!(CLOSE_LIMIT < Duration::from_secs(5));
}

#[test]
fn unlock_needs_the_pin_again_after_every_boot() {
    // At start every window is closed: a window opened before the Agent last stopped, a session
    // that locked while it was down, and a window a restart would otherwise leave open.
    let closer = FakeCloser::new(&[1000, 1001], Behaviour::Close);
    let state = manager(&closer, Some(vec![1000, 1001]), &Records::default());
    assert_eq!(
        state.handle(UnlockEvent::Started),
        vec![
            closed(1000, CloseCause::Start),
            closed(1001, CloseCause::Start)
        ]
    );
    // Nothing here can open a window: the manager's only collaborator that reaches the TPM is a
    // `Closer`, whose one action is to close. The only writer of 1 is the PIN check of the login and
    // lock screens (`a_right_pin_at_the_lock_screen_opens_the_window`).
}

#[test]
fn a_failed_close_is_audited_and_never_reported_as_closed() {
    let closer = FakeCloser::new(&[1000], Behaviour::Fail);
    let records = Records::default();
    let state = manager(&closer, Some(Vec::new()), &records);
    let answer = state.handle(UnlockEvent::Locked { uid: Some(1000) });
    assert_eq!(
        answer,
        vec![Closed {
            uid: 1000,
            cause: CloseCause::Lock,
            done: false
        }]
    );
    assert_eq!(
        records.all(),
        vec![("window_not_closed".to_string(), "lock".to_string())]
    );
}

#[test]
fn a_user_without_an_unlock_index_gets_no_close() {
    let closer = FakeCloser::new(&[1000], Behaviour::Close);
    let records = Records::default();
    let state = manager(&closer, Some(Vec::new()), &records);
    assert_eq!(
        state.handle(UnlockEvent::Locked { uid: Some(1001) }),
        Vec::new()
    );
    assert!(closer.asked().is_empty());
    assert!(records.all().is_empty());
    let nobody = FakeCloser::new(&[], Behaviour::Close);
    let state = manager(&nobody, None, &records);
    assert_eq!(state.handle(UnlockEvent::PrepareForSleep), Vec::new());
    assert!(nobody.asked().is_empty());
}

#[test]
fn a_lock_of_a_session_whose_user_is_unknown_closes_every_window() {
    let closer = FakeCloser::new(&[1000, 1001], Behaviour::Close);
    let state = manager(&closer, Some(vec![1000, 1001]), &Records::default());
    assert_eq!(
        state.handle(UnlockEvent::Locked { uid: None }),
        vec![
            closed(1000, CloseCause::Lock),
            closed(1001, CloseCause::Lock)
        ]
    );
}
