//! Tests of the wire format: what encodes and decodes, and what is refused.

use super::*;

fn auth(b: u8) -> Auth {
    Zeroizing::new([b; AUTH_BYTES])
}

fn blobs() -> Blobs {
    Blobs {
        public: vec![1, 2, 3],
        private: vec![4; 300],
    }
}

/// A request as bytes and back.
fn roundtrip(request: &Request) -> Request {
    let body = encode_request(request).unwrap();
    decode_request(&body).unwrap()
}

#[test]
fn every_request_survives_encoding() {
    match roundtrip(&Request::Enrol { auth: auth(7) }) {
        Request::Enrol { auth: a } => assert_eq!(*a, [7; AUTH_BYTES]),
        _ => panic!("another request"),
    }
    match roundtrip(&Request::MakeAgentKey { auth: auth(9) }) {
        Request::MakeAgentKey { auth: a } => assert_eq!(*a, [9; AUTH_BYTES]),
        _ => panic!("another request"),
    }
    match roundtrip(&Request::Verify {
        blobs: blobs(),
        auth: auth(8),
    }) {
        Request::Verify { blobs: b, auth: a } => {
            assert!(b == blobs());
            assert_eq!(*a, [8; AUTH_BYTES]);
        }
        _ => panic!("another request"),
    }
    match roundtrip(&Request::ChangeAuth {
        blobs: blobs(),
        old: auth(1),
        new: auth(2),
    }) {
        Request::ChangeAuth { blobs: b, old, new } => {
            assert!(b == blobs());
            assert_eq!((*old, *new), ([1; AUTH_BYTES], [2; AUTH_BYTES]));
        }
        _ => panic!("another request"),
    }
}

#[test]
fn a_request_that_is_not_exactly_one_request_is_refused() {
    let good = encode_request(&Request::Verify {
        blobs: blobs(),
        auth: auth(8),
    })
    .unwrap();
    // Cut short at every length, and with a byte too many.
    for length in 0..good.len() {
        assert!(decode_request(&good[..length]).is_none(), "cut at {length}");
    }
    let mut longer = good.to_vec();
    longer.push(0);
    assert!(decode_request(&longer).is_none());
    // An operation that does not exist, and an authorisation value of the wrong length.
    assert!(decode_request(&[0]).is_none());
    assert!(decode_request(&[9, 0, 0]).is_none());
    let mut short_auth = vec![1_u8, 0, 31];
    short_auth.extend_from_slice(&[0; 31]);
    assert!(decode_request(&short_auth).is_none());
}

#[test]
fn a_response_survives_encoding_and_a_bad_one_is_refused() {
    let with_blobs = Response {
        status: STATUS_OK,
        blobs: Some(blobs()),
        macs: Vec::new(),
    };
    let decoded = decode_response(&encode_response(&with_blobs).unwrap()).unwrap();
    assert_eq!(decoded.status, STATUS_OK);
    assert!(decoded.blobs.unwrap() == blobs());
    for status in [STATUS_OK, STATUS_WRONG, STATUS_LOCKED, STATUS_FAILED] {
        let plain = decode_response(&[status]).unwrap();
        assert_eq!(plain.status, status);
        assert!(plain.blobs.is_none());
    }
    assert!(decode_response(&[]).is_none());
    assert!(decode_response(&[4]).is_none(), "an unknown status");
    assert!(
        decode_response(&[0, 0, 5, 1]).is_none(),
        "a field that is cut short"
    );
}

#[test]
fn frames_have_a_length_and_a_limit() {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, b"hello").unwrap();
    assert_eq!(&bytes[..4], &5_u32.to_be_bytes());
    assert_eq!(
        read_frame(&mut bytes.as_slice())
            .unwrap()
            .unwrap()
            .as_slice(),
        b"hello"
    );
    // A length of zero or over the limit is refused without reading the body.
    assert!(read_frame(&mut 0_u32.to_be_bytes().as_slice())
        .unwrap()
        .is_none());
    let too_long = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes();
    assert!(read_frame(&mut too_long.as_slice()).unwrap().is_none());
    // A frame cut short is an error, not a short body.
    assert!(read_frame(&mut [0, 0, 0, 9, 1, 2].as_slice()).is_err());
    assert!(write_frame(&mut Vec::new(), &[]).is_err());
    assert!(write_frame(&mut Vec::new(), &vec![0; MAX_FRAME + 1]).is_err());
}

#[test]
fn limits_survive_encoding() {
    let limits = TpmLimits {
        max_tries: 3,
        interval_secs: 1000,
        recovery_secs: 1000,
    };
    let body = encode_limits(&limits);
    assert_eq!(body.len(), 13);
    assert_eq!(decode_limits(&body), Some(Ok(limits)));
}

#[test]
fn a_limits_answer_that_is_not_exactly_one_answer_is_refused() {
    let body = encode_limits(&TpmLimits {
        max_tries: 3,
        interval_secs: 1000,
        recovery_secs: 1000,
    });
    for cut in 2..13 {
        assert_eq!(decode_limits(&body[..cut]), None, "cut at {cut}");
    }
    let mut longer = body.clone();
    longer.push(0);
    assert_eq!(decode_limits(&longer), None);
    assert_eq!(decode_limits(&[STATUS_LOCKED]), Some(Err(STATUS_LOCKED)));
    assert_eq!(decode_limits(&[STATUS_OK]), None);
    assert_eq!(decode_limits(&[9]), None);
    assert_eq!(decode_limits(&[]), None);
}

#[test]
fn a_limits_request_is_one_byte() {
    assert_eq!(&**encode_request(&Request::Limits).unwrap(), &[4]);
    assert!(matches!(decode_request(&[4]), Some(Request::Limits)));
    assert!(decode_request(&[4, 0]).is_none());
}

#[test]
fn a_loads_request_survives_encoding_and_is_exactly_one_request() {
    match roundtrip(&Request::Loads {
        blobs: blobs(),
        unlock: None,
    }) {
        Request::Loads {
            blobs: b,
            unlock: None,
        } => assert_eq!(b, blobs()),
        _ => panic!("another request"),
    }
    let body = encode_request(&Request::Loads {
        blobs: blobs(),
        unlock: None,
    })
    .unwrap();
    assert_eq!(body[0], 5);
    let mut longer = body.to_vec();
    longer.push(0);
    assert!(decode_request(&longer).is_none());
    assert!(decode_request(&body[..body.len() - 1]).is_none());
}

#[test]
fn a_request_holding_an_auth_value_is_built_without_growing_its_buffer() {
    for request in [
        Request::Limits,
        Request::Loads {
            blobs: blobs(),
            unlock: None,
        },
        Request::Loads {
            blobs: blobs(),
            unlock: Some(unlock(true)),
        },
        Request::Enrol { auth: auth(1) },
        Request::Verify {
            blobs: blobs(),
            auth: auth(2),
        },
        Request::ChangeAuth {
            blobs: blobs(),
            old: auth(3),
            new: auth(4),
        },
        Request::HistoryMacs {
            blobs: blobs(),
            auth: auth(5),
            key: Some(blobs()),
            inputs: vec![auth(6), auth(7)],
            unlock: None,
        },
        Request::HistoryMacs {
            blobs: blobs(),
            auth: auth(5),
            key: Some(blobs()),
            inputs: vec![auth(6), auth(7)],
            unlock: Some(unlock(true)),
        },
        Request::HistoryMacs {
            blobs: blobs(),
            auth: auth(5),
            key: None,
            inputs: vec![auth(6)],
            unlock: None,
        },
        Request::EnrolWithUnlock {
            pin: auth(1),
            agent: blobs(),
            agent_auth: auth(2),
        },
        Request::OpenWindow {
            root: blobs(),
            unlock: unlock(true),
            pin: auth(3),
        },
        Request::VerifyBound {
            root: blobs(),
            unlock: unlock(false),
            auth: auth(3),
        },
        Request::ChangePin {
            root: blobs(),
            unlock: unlock(true),
            old: auth(3),
            new: auth(4),
        },
        Request::CloseWindow {
            root: blobs(),
            unlock: unlock(true),
            agent: blobs(),
            agent_auth: auth(4),
        },
        Request::OpenByMatch {
            root: blobs(),
            unlock: unlock(false),
            agent: blobs(),
            agent_auth: auth(4),
        },
    ] {
        let reserved = request_length(&request);
        let body = encode_request(&request).unwrap();
        // Every byte was reserved up front, and no more were needed: the buffer was never moved.
        assert_eq!(body.len(), reserved);
        assert_eq!(body.capacity(), reserved);
    }
}

/// A history request with `key` and `inputs`.
fn history(key: Option<Blobs>, inputs: Vec<Auth>) -> Request {
    Request::HistoryMacs {
        blobs: blobs(),
        auth: auth(9),
        key,
        inputs,
        unlock: None,
    }
}

#[test]
fn a_history_request_and_its_answer_survive_the_wire() {
    for key in [None, Some(blobs())] {
        match roundtrip(&history(key.clone(), vec![auth(1), auth(2)])) {
            Request::HistoryMacs {
                blobs: b,
                auth: a,
                key: k,
                inputs,
                unlock: None,
            } => {
                assert_eq!(b, blobs());
                assert_eq!(*a, [9; AUTH_BYTES]);
                assert_eq!(k, key);
                let inputs: Vec<[u8; AUTH_BYTES]> = inputs.iter().map(|i| **i).collect();
                assert_eq!(inputs, vec![[1; AUTH_BYTES], [2; AUTH_BYTES]]);
            }
            _ => panic!("another request"),
        }
    }
    let answer = Response {
        status: STATUS_OK,
        blobs: Some(blobs()),
        macs: vec![[3; AUTH_BYTES], [4; AUTH_BYTES]],
    };
    let decoded = decode_response(&encode_response(&answer).unwrap()).unwrap();
    assert_eq!(decoded.status, STATUS_OK);
    assert_eq!(decoded.blobs, Some(blobs()));
    assert_eq!(decoded.macs, answer.macs);
    // Hashes without a key are not an answer anyone sends.
    let orphan = Response {
        status: STATUS_OK,
        blobs: None,
        macs: vec![[3; AUTH_BYTES]],
    };
    assert!(encode_response(&orphan).is_none());
}

#[test]
fn a_history_request_with_no_input_or_more_than_two_is_refused() {
    assert!(encode_request(&history(None, Vec::new())).is_none());
    assert!(encode_request(&history(None, vec![auth(1), auth(2), auth(3)])).is_none());
    // Built by hand, as a client that ignores the limit would send it.
    let two = encode_request(&history(None, vec![auth(1), auth(2)])).unwrap();
    let count_at = two.len() - 2 * (2 + AUTH_BYTES) - 1;
    assert_eq!(two[count_at], 2);
    for count in [0_u8, 3] {
        let mut bad = two.to_vec();
        bad[count_at] = count;
        if count == 3 {
            bad.extend_from_slice(&[0, 32]);
            bad.extend_from_slice(&[1; AUTH_BYTES]);
        }
        assert!(decode_request(&bad).is_none(), "{count} inputs");
    }
    // A key flag that is neither 0 nor 1, and a cut at every length.
    let mut flag = two.to_vec();
    flag[count_at - 1] = 2;
    assert!(decode_request(&flag).is_none());
    for length in 0..two.len() {
        assert!(decode_request(&two[..length]).is_none(), "cut at {length}");
    }
    // An answer with three hashes, or a hash of the wrong length.
    let mut three = vec![STATUS_OK, 0, 1, 7, 0, 1, 8, 3];
    for _ in 0..3 {
        three.extend_from_slice(&[0, 32]);
        three.extend_from_slice(&[1; AUTH_BYTES]);
    }
    assert!(decode_response(&three).is_none());
    let short = [STATUS_OK, 0, 1, 7, 0, 1, 8, 1, 0, 31];
    assert!(decode_response(&short).is_none());
}

/// An unlock index record, with or without the match branch.
fn unlock(with_match: bool) -> Unlock {
    Unlock {
        key: Blobs {
            public: vec![5; 40],
            private: vec![6; 90],
        },
        index: 0x0180_0003,
        pin_branch: [7; 32],
        lock_branch: [8; 32],
        match_branch: with_match.then_some([9; 32]),
    }
}

#[test]
fn the_unlock_requests_survive_the_wire() {
    match roundtrip(&Request::EnrolWithUnlock {
        pin: auth(1),
        agent: blobs(),
        agent_auth: auth(2),
    }) {
        Request::EnrolWithUnlock {
            pin,
            agent,
            agent_auth,
        } => {
            assert_eq!((*pin, *agent_auth), ([1; AUTH_BYTES], [2; AUTH_BYTES]));
            assert!(agent == blobs());
        }
        _ => panic!("another request"),
    }
    for with_match in [false, true] {
        match roundtrip(&Request::OpenWindow {
            root: blobs(),
            unlock: unlock(with_match),
            pin: auth(3),
        }) {
            Request::OpenWindow {
                root,
                unlock: u,
                pin,
            } => {
                assert!(root == blobs() && u == unlock(with_match));
                assert_eq!(*pin, [3; AUTH_BYTES]);
            }
            _ => panic!("another request"),
        }
        match roundtrip(&Request::VerifyBound {
            root: blobs(),
            unlock: unlock(with_match),
            auth: auth(3),
        }) {
            Request::VerifyBound {
                root,
                unlock: u,
                auth: a,
            } => {
                assert!(root == blobs() && u == unlock(with_match));
                assert_eq!(*a, [3; AUTH_BYTES]);
            }
            _ => panic!("another request"),
        }
        match roundtrip(&Request::ChangePin {
            root: blobs(),
            unlock: unlock(with_match),
            old: auth(3),
            new: auth(4),
        }) {
            Request::ChangePin {
                root,
                unlock: u,
                old,
                new,
            } => {
                assert!(root == blobs() && u == unlock(with_match));
                assert_eq!((*old, *new), ([3; AUTH_BYTES], [4; AUTH_BYTES]));
            }
            _ => panic!("another request"),
        }
        match roundtrip(&Request::CloseWindow {
            root: blobs(),
            unlock: unlock(with_match),
            agent: blobs(),
            agent_auth: auth(4),
        }) {
            Request::CloseWindow {
                root,
                unlock: u,
                agent,
                agent_auth,
            } => {
                assert!(root == blobs() && u == unlock(with_match) && agent == blobs());
                assert_eq!(*agent_auth, [4; AUTH_BYTES]);
            }
            _ => panic!("another request"),
        }
        match roundtrip(&Request::OpenByMatch {
            root: blobs(),
            unlock: unlock(with_match),
            agent: blobs(),
            agent_auth: auth(4),
        }) {
            Request::OpenByMatch {
                root,
                unlock: u,
                agent,
                agent_auth,
            } => {
                assert!(root == blobs() && u == unlock(with_match) && agent == blobs());
                assert_eq!(*agent_auth, [4; AUTH_BYTES]);
            }
            _ => panic!("another request"),
        }
    }
}

#[test]
fn an_unlock_record_of_the_wrong_shape_is_refused() {
    let good = encode_request(&Request::OpenWindow {
        root: blobs(),
        unlock: unlock(true),
        pin: auth(3),
    })
    .unwrap();
    for length in 0..good.len() {
        assert!(decode_request(&good[..length]).is_none(), "cut at {length}");
    }
    // The unlock record starts after the operation byte and the root key's two fields.
    let at = 1 + 2 + blobs().public.len() + 2 + blobs().private.len();
    let index_at = at + 2 + 40 + 2 + 90;
    // A handle of three bytes instead of four.
    let mut short_index = good[..index_at].to_vec();
    short_index.extend_from_slice(&[0, 3, 1, 0x80, 0]);
    short_index.extend_from_slice(&good[index_at + 6..]);
    assert!(decode_request(&short_index).is_none());
    // A match-branch flag that is neither 0 nor 1.
    let flag_at = index_at + 6 + 2 * (2 + 32);
    assert_eq!(good[flag_at], 1);
    let mut bad_flag = good.to_vec();
    bad_flag[flag_at] = 2;
    assert!(decode_request(&bad_flag).is_none());
    // A branch digest of 31 bytes.
    let mut short_digest = good[..index_at + 6].to_vec();
    short_digest.extend_from_slice(&[0, 31]);
    short_digest.extend_from_slice(&[7; 31]);
    short_digest.extend_from_slice(&good[index_at + 6 + 34..]);
    assert!(decode_request(&short_digest).is_none());
}

#[test]
fn an_enrolment_answer_survives_the_wire_and_a_bad_one_is_refused() {
    for with_match in [false, true] {
        let body = encode_enrolled(&blobs(), &unlock(with_match)).unwrap();
        assert_eq!(
            decode_enrolled(&body),
            Some(Ok((blobs(), unlock(with_match))))
        );
        for length in 1..body.len() {
            assert!(
                decode_enrolled(&body[..length]).is_none(),
                "cut at {length}"
            );
        }
        let mut longer = body.clone();
        longer.push(0);
        assert!(decode_enrolled(&longer).is_none());
    }
    for status in [STATUS_WRONG, STATUS_LOCKED, STATUS_FAILED] {
        assert_eq!(decode_enrolled(&[status]), Some(Err(status)));
    }
    assert!(decode_enrolled(&[]).is_none());
    assert!(decode_enrolled(&[STATUS_OK]).is_none());
    assert!(decode_enrolled(&[4]).is_none());
}

#[test]
fn a_loads_and_a_history_request_with_an_unlock_index_survive_the_wire() {
    match roundtrip(&Request::Loads {
        blobs: blobs(),
        unlock: Some(unlock(true)),
    }) {
        Request::Loads {
            blobs: b,
            unlock: Some(u),
        } => {
            assert_eq!(b, blobs());
            assert_eq!(u, unlock(true));
        }
        _ => panic!("another request"),
    }
    let bound = Request::HistoryMacs {
        blobs: blobs(),
        auth: auth(9),
        key: Some(blobs()),
        inputs: vec![auth(1)],
        unlock: Some(unlock(false)),
    };
    let body = encode_request(&bound).unwrap();
    assert_eq!(body[0], 15);
    match decode_request(&body) {
        Some(Request::HistoryMacs {
            unlock: Some(u),
            key: Some(_),
            ..
        }) => assert_eq!(u, unlock(false)),
        _ => panic!("another request"),
    }
    // The index is the last field: without it, or with a byte more, it is no request.
    assert!(decode_request(&body[..body.len() - 1]).is_none());
    let mut longer = body.to_vec();
    longer.push(0);
    assert!(decode_request(&longer).is_none());
}
