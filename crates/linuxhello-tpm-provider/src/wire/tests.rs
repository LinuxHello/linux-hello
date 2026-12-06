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
    match roundtrip(&Request::Loads { blobs: blobs() }) {
        Request::Loads { blobs: b } => assert_eq!(b, blobs()),
        _ => panic!("another request"),
    }
    let body = encode_request(&Request::Loads { blobs: blobs() }).unwrap();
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
        Request::Loads { blobs: blobs() },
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
        },
        Request::HistoryMacs {
            blobs: blobs(),
            auth: auth(5),
            key: None,
            inputs: vec![auth(6)],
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
