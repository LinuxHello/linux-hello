use std::collections::HashMap;
use std::time::{Duration, Instant};

use ciborium::Value as C;
use linuxhello_dbus::ctap_status::WAITS_FOR_USER;
use zbus::OwnedVariant;

use super::*;
use crate::ctap2::{self, GET_ASSERTION};
use crate::ctaphid::{
    self, BROADCAST, CBOR, ERR_CHANNEL_BUSY, ERR_INVALID_CMD, INIT, KEEPALIVE_PROCESSING,
    KEEPALIVE_UP_NEEDED, LOCK, MSG, PING, WINK,
};

/// A CTAP2 getAssertion message long enough to need three reports.
fn get_assertion() -> Vec<u8> {
    let body = C::Map(vec![
        (C::from(1), C::Text("example.com".into())),
        (C::from(2), C::Bytes(vec![1; 32])),
        (
            C::from(3),
            C::Array(vec![C::Map(vec![
                (C::Text("type".into()), C::Text("public-key".into())),
                (C::Text("id".into()), C::Bytes(vec![7; 64])),
            ])]),
        ),
    ]);
    let mut out = vec![GET_ASSERTION];
    ciborium::ser::into_writer(&body, &mut out).expect("encodes");
    out
}

/// A key with channels 1 and 2 handed out, and the time it starts at.
fn key() -> (KeyRequests, Instant) {
    let mut key = KeyRequests::new();
    let now = Instant::now();
    for _ in 0..2 {
        let init = ctaphid::frames(BROADCAST, INIT, &[0; 8]).expect("fits");
        let actions = key.report(&init[0], now);
        assert!(matches!(actions.as_slice(), [Action::Write(_)]));
    }
    (key, now)
}

/// Sends the message `cmd`/`data` on channel `cid` and returns every action it gave.
fn send(key: &mut KeyRequests, cid: u32, cmd: u8, data: &[u8], now: Instant) -> Vec<Action> {
    ctaphid::frames(cid, cmd, data)
        .expect("fits")
        .iter()
        .flat_map(|report| key.report(report, now))
        .collect()
}

/// The reports of a message `cmd`/`data` on channel `cid`.
fn written(cid: u32, cmd: u8, data: &[u8]) -> Action {
    Action::Write(ctaphid::frames(cid, cmd, data).expect("fits"))
}

/// One CTAPHID error report on channel `cid`.
fn hid_error(cid: u32, code: u8) -> Action {
    Action::Write(vec![ctaphid::error(cid, code)])
}

/// One keep-alive report on channel `cid`.
fn keepalive(cid: u32, status: u8) -> Action {
    Action::Write(vec![ctaphid::keepalive(cid, status)])
}

/// The number of `Call` actions in `actions`.
fn calls(actions: &[Action]) -> usize {
    actions
        .iter()
        .filter(|a| matches!(a, Action::Call { .. }))
        .count()
}

/// A get-assertion answer the encoder accepts.
fn assertion() -> HashMap<String, OwnedVariant> {
    let mut m = HashMap::new();
    for (key, value) in [
        ("credential_id", vec![7u8; 64]),
        ("auth_data", vec![3u8; 37]),
        ("signature", vec![4u8; 70]),
    ] {
        m.insert(
            key.to_owned(),
            OwnedVariant::try_from(zbus::Variant::from(value)).expect("owned"),
        );
    }
    m
}

#[test]
fn a_cbor_request_becomes_one_agent_call() {
    let (mut key, now) = key();
    let message = get_assertion();
    assert!(ctaphid::frames(1, CBOR, &message).expect("fits").len() >= 3);
    let actions = send(&mut key, 1, CBOR, &message, now);
    let expected = ctap2::decode(&message).expect("decodes");
    assert_eq!(
        actions,
        vec![Action::Call {
            request: 1,
            call: expected
        }]
    );
    key.answered(1, Outcome::Refused, now);
    let actions = send(&mut key, 1, CBOR, &message, now);
    assert!(matches!(
        actions.as_slice(),
        [Action::Call { request: 2, .. }]
    ));
}

#[test]
fn an_untranslated_command_gets_invalid_command_without_a_call() {
    let (mut key, now) = key();
    let actions = send(&mut key, 1, CBOR, &[0x06, 0xA0], now);
    assert_eq!(actions, vec![written(1, CBOR, &[0x01])]);
    assert_eq!(
        send(&mut key, 1, MSG, &[0; 8], now),
        vec![hid_error(1, ERR_INVALID_CMD)]
    );
    assert_eq!(
        send(&mut key, 1, LOCK, &[5], now),
        vec![hid_error(1, ERR_INVALID_CMD)]
    );
}

#[test]
fn ping_and_wink_are_answered_without_a_call() {
    let (mut key, now) = key();
    let data: Vec<u8> = (0..100).collect();
    assert_eq!(
        send(&mut key, 1, PING, &data, now),
        vec![written(1, PING, &data)]
    );
    assert_eq!(
        send(&mut key, 2, WINK, &[], now),
        vec![written(2, WINK, &[])]
    );
}

#[test]
fn a_second_request_while_one_is_in_flight_is_busy() {
    let (mut key, now) = key();
    let message = get_assertion();
    assert_eq!(calls(&send(&mut key, 1, CBOR, &message, now)), 1);
    assert_eq!(
        send(&mut key, 1, CBOR, &message, now),
        vec![hid_error(1, ERR_CHANNEL_BUSY)]
    );
    assert_eq!(
        send(&mut key, 2, CBOR, &message, now),
        vec![hid_error(2, ERR_CHANNEL_BUSY)]
    );
    assert_eq!(
        send(&mut key, 2, PING, &[1], now),
        vec![hid_error(2, ERR_CHANNEL_BUSY)]
    );
}

#[test]
fn keepalives_say_processing_then_presence_needed() {
    let (mut key, now) = key();
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert!(key.tick(now + Duration::from_millis(99)).is_empty());
    assert_eq!(
        key.tick(now + Duration::from_millis(100)),
        vec![keepalive(1, KEEPALIVE_PROCESSING)]
    );
    assert!(key.tick(now + Duration::from_millis(150)).is_empty());
    assert_eq!(
        key.tick(now + Duration::from_millis(200)),
        vec![keepalive(1, KEEPALIVE_PROCESSING)]
    );
    assert!(key.status(2, WAITS_FOR_USER).is_empty());
    assert_eq!(
        key.tick(now + Duration::from_millis(300)),
        vec![keepalive(1, KEEPALIVE_PROCESSING)]
    );
    assert!(key.status(1, WAITS_FOR_USER).is_empty());
    assert_eq!(
        key.tick(now + Duration::from_millis(400)),
        vec![keepalive(1, KEEPALIVE_UP_NEEDED)]
    );
}

#[test]
fn a_browser_cancel_becomes_one_ctap_cancel() {
    let (mut key, now) = key();
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert!(send(&mut key, 2, ctaphid::CANCEL, &[], now).is_empty());
    assert_eq!(
        send(&mut key, 1, ctaphid::CANCEL, &[], now),
        vec![Action::Cancel { request: 1 }]
    );
    assert!(send(&mut key, 1, ctaphid::CANCEL, &[], now).is_empty());
    assert_eq!(
        key.answered(1, Outcome::Answer(0x2D, HashMap::new()), now),
        vec![written(1, CBOR, &[0x2D])]
    );
}

#[test]
fn a_request_nobody_can_receive_is_cancelled_once() {
    let (mut key, now) = key();
    assert!(key.closed().is_empty(), "nothing waits");
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert_eq!(key.closed(), vec![Action::Cancel { request: 1 }]);
    assert!(key.closed().is_empty());
    key.answered(1, Outcome::Answer(0x2D, HashMap::new()), now);
    assert_eq!(calls(&send(&mut key, 2, CBOR, &get_assertion(), now)), 1);
}

#[test]
fn a_cancel_with_nothing_in_flight_does_nothing() {
    let (mut key, now) = key();
    assert!(send(&mut key, 1, ctaphid::CANCEL, &[], now).is_empty());
}

#[test]
fn the_agents_answer_is_written_back_on_the_requests_channel() {
    let (mut key, now) = key();
    send(&mut key, 2, CBOR, &get_assertion(), now);
    let answer = assertion();
    let expected = ctap2::encode_get_assertion(0x00, &answer).expect("encodes");
    assert_eq!(
        key.answered(1, Outcome::Answer(0x00, answer), now),
        vec![written(2, CBOR, &expected)]
    );
    assert_eq!(calls(&send(&mut key, 1, CBOR, &get_assertion(), now)), 1);
}

#[test]
fn an_answer_the_encoder_refuses_is_written_as_its_error() {
    let (mut key, now) = key();
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert_eq!(
        key.answered(1, Outcome::Answer(0x00, HashMap::new()), now),
        vec![written(1, CBOR, &[ctap2::ERR_OTHER])]
    );
}

#[test]
fn get_info_is_encoded_as_info_and_never_cancelled() {
    let (mut key, now) = key();
    let actions = send(&mut key, 1, CBOR, &[ctap2::GET_INFO], now);
    assert_eq!(
        actions,
        vec![Action::Call {
            request: 1,
            call: ctap2::Request::GetInfo
        }]
    );
    assert!(send(&mut key, 1, ctaphid::CANCEL, &[], now).is_empty());
    assert_eq!(
        key.answered(1, Outcome::Info(HashMap::new()), now),
        vec![written(1, CBOR, &[ctap2::ERR_OTHER])]
    );
}

#[test]
fn a_refused_call_answers_other_error() {
    let (mut key, now) = key();
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert_eq!(
        key.answered(1, Outcome::Refused, now),
        vec![written(1, CBOR, &[0x7F])]
    );
}

#[test]
fn a_late_answer_is_dropped() {
    let (mut key, now) = key();
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert!(!key.answered(1, Outcome::Refused, now).is_empty());
    assert!(key.answered(1, Outcome::Refused, now).is_empty());
    assert!(key.answered(9, Outcome::Refused, now).is_empty());
    send(&mut key, 1, CBOR, &get_assertion(), now);
    assert!(key.answered(1, Outcome::Refused, now).is_empty());
}

#[test]
fn a_request_the_agent_never_answers_ends_after_the_helpers_wait() {
    let (mut key, now) = key();
    send(&mut key, 1, CBOR, &get_assertion(), now);
    let end = now + HELPER_WAIT;
    assert_eq!(
        key.tick(end),
        vec![written(1, CBOR, &[0x7F]), Action::Cancel { request: 1 }]
    );
    assert!(key.answered(1, Outcome::Refused, end).is_empty());
    assert_eq!(calls(&send(&mut key, 1, CBOR, &get_assertion(), end)), 1);
}

#[test]
fn a_late_continuation_is_reported_by_tick() {
    let (mut key, now) = key();
    let reports = ctaphid::frames(1, CBOR, &get_assertion()).expect("fits");
    assert!(key.report(&reports[0], now).is_empty());
    assert_eq!(
        key.tick(now + Duration::from_millis(501)),
        vec![hid_error(1, ctaphid::ERR_MSG_TIMEOUT)]
    );
}

/// The request number of the one `Call` in `actions`.
fn number(actions: &[Action]) -> u32 {
    match actions {
        [Action::Call { request, .. }] => *request,
        other => panic!("not one call: {other:?}"),
    }
}

/// A key on `numbers` with channel 1 handed out.
fn sharing(numbers: &std::sync::Arc<RequestNumbers>, now: Instant) -> KeyRequests {
    let mut key = KeyRequests::sharing(std::sync::Arc::clone(numbers));
    let init = ctaphid::frames(BROADCAST, INIT, &[0; 8]).expect("fits");
    assert!(matches!(
        key.report(&init[0], now).as_slice(),
        [Action::Write(_)]
    ));
    key
}

#[test]
fn two_keys_sharing_numbers_never_use_the_same_number() {
    let numbers = std::sync::Arc::new(RequestNumbers::default());
    let now = Instant::now();
    let mut keys = [sharing(&numbers, now), sharing(&numbers, now)];
    let mut seen = Vec::new();
    for round in 0..3 {
        for key in &mut keys {
            let request = number(&send(key, 1, CBOR, &get_assertion(), now));
            assert!(
                !key.answered(request, Outcome::Refused, now).is_empty(),
                "{round}"
            );
            seen.push(request);
        }
    }
    let mut distinct = seen.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), seen.len(), "{seen:?}");
    assert!(!seen.contains(&0));
}

#[test]
fn request_numbers_skip_zero_when_they_wrap() {
    let numbers = RequestNumbers::starting_at(u32::MAX - 1);
    assert_eq!(numbers.next(), u32::MAX - 1);
    assert_eq!(numbers.next(), u32::MAX);
    assert_eq!(numbers.next(), 1);
    assert_eq!(RequestNumbers::starting_at(0).next(), 1);
}
