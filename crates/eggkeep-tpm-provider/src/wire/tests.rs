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
        counted: 2,
        max_tries: 3,
        interval_secs: 1000,
        recovery_secs: 1000,
    };
    let body = encode_limits(&limits);
    assert_eq!(body.len(), 17);
    assert_eq!(decode_limits(&body), Some(Ok(limits)));
}

#[test]
fn a_limits_answer_that_is_not_exactly_one_answer_is_refused() {
    let body = encode_limits(&TpmLimits {
        counted: 2,
        max_tries: 3,
        interval_secs: 1000,
        recovery_secs: 1000,
    });
    for cut in 2..17 {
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
fn a_question_about_the_kind_of_tpm_is_one_byte() {
    assert_eq!(&**encode_request(&Request::IsSoftware).unwrap(), &[26]);
    assert!(matches!(decode_request(&[26]), Some(Request::IsSoftware)));
    assert!(decode_request(&[26, 0]).is_none());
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
        Request::WindowIsOpen {
            unlock: unlock(true),
        },
        Request::OpenWindowByMatch {
            root: blobs(),
            unlock: unlock(true),
            agent: blobs(),
            agent_auth: auth(4),
        },
        Request::PinTypedSinceStart {
            unlock: unlock(true),
        },
        Request::ForgetUnlock {
            unlock: unlock(true),
        },
        seal(None),
        seal(Some(unlock(true))),
        unseal(None),
        unseal(Some(unlock(false))),
        unseal_by_match(),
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
        match roundtrip(&Request::OpenWindowByMatch {
            root: blobs(),
            unlock: unlock(with_match),
            agent: blobs(),
            agent_auth: auth(4),
        }) {
            Request::OpenWindowByMatch {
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
        match roundtrip(&Request::PinTypedSinceStart {
            unlock: unlock(with_match),
        }) {
            Request::PinTypedSinceStart { unlock: u } => assert!(u == unlock(with_match)),
            _ => panic!("another request"),
        }
        match roundtrip(&Request::ForgetUnlock {
            unlock: unlock(with_match),
        }) {
            Request::ForgetUnlock { unlock: u } => assert!(u == unlock(with_match)),
            _ => panic!("another request"),
        }
        match roundtrip(&Request::WindowIsOpen {
            unlock: unlock(with_match),
        }) {
            Request::WindowIsOpen { unlock: u } => assert!(u == unlock(with_match)),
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

/// The four passkey requests, each with every combination of its optional fields.
fn credential_requests() -> Vec<Request> {
    let mut requests = Vec::new();
    for with_unlock in [false, true] {
        for with_site_key in [false, true] {
            requests.push(Request::MakeCredential {
                root: blobs(),
                unlock: with_unlock.then(|| unlock(true)),
                pin: auth(1),
                site_key: with_site_key.then(blobs),
                rp_id_hash: [0x11; 32],
            });
        }
        requests.push(Request::SignWithCredential {
            root: blobs(),
            unlock: with_unlock.then(|| unlock(false)),
            pin: auth(2),
            site_key: blobs(),
            key: blobs(),
            rp_id_hash: [0x22; 32],
            digest: [0x33; 32],
        });
    }
    for with_site_key in [false, true] {
        requests.push(Request::MakeCredentialByMatch {
            root: blobs(),
            unlock: unlock(true),
            agent: blobs(),
            agent_auth: auth(3),
            site_key: with_site_key.then(blobs),
            rp_id_hash: [0x44; 32],
        });
    }
    requests.push(Request::SignWithCredentialByMatch {
        root: blobs(),
        unlock: unlock(true),
        agent: blobs(),
        agent_auth: auth(4),
        site_key: blobs(),
        key: blobs(),
        rp_id_hash: [0x55; 32],
        digest: [0x66; 32],
    });
    requests
}

/// `Request` has no `PartialEq` (it holds secrets), so a round trip is checked on the bytes: what
/// decodes encodes again to the very same body, and it is the same kind of request.
#[test]
fn each_credential_request_round_trips() {
    for request in credential_requests() {
        let body = encode_request(&request).unwrap();
        let back = decode_request(&body).expect("decodes");
        assert_eq!(
            std::mem::discriminant(&back),
            std::mem::discriminant(&request)
        );
        assert_eq!(*encode_request(&back).unwrap(), *body);
        // Built without growing its buffer, like every request holding an auth value.
        assert_eq!(body.len(), request_length(&request));
        assert_eq!(body.capacity(), request_length(&request));
    }
    // The optional fields come back as they went.
    match roundtrip(&Request::MakeCredential {
        root: blobs(),
        unlock: Some(unlock(true)),
        pin: auth(1),
        site_key: None,
        rp_id_hash: [0x11; 32],
    }) {
        Request::MakeCredential {
            root,
            unlock: u,
            pin,
            site_key,
            rp_id_hash,
        } => {
            assert_eq!(root, blobs());
            assert_eq!(u, Some(unlock(true)));
            assert_eq!(*pin, [1; AUTH_BYTES]);
            assert_eq!(site_key, None);
            assert_eq!(rp_id_hash, [0x11; 32]);
        }
        _ => panic!("another request"),
    }
    match roundtrip(&Request::SignWithCredentialByMatch {
        root: blobs(),
        unlock: unlock(false),
        agent: blobs(),
        agent_auth: auth(4),
        site_key: blobs(),
        key: Blobs {
            public: vec![7; 90],
            private: vec![8; 128],
        },
        rp_id_hash: [0x55; 32],
        digest: [0x66; 32],
    }) {
        Request::SignWithCredentialByMatch {
            agent_auth,
            key,
            rp_id_hash,
            digest,
            ..
        } => {
            assert_eq!(*agent_auth, [4; AUTH_BYTES]);
            assert_eq!(key.public, vec![7; 90]);
            assert_eq!((rp_id_hash, digest), ([0x55; 32], [0x66; 32]));
        }
        _ => panic!("another request"),
    }
}

/// A `MakeCredential` body without the optional fields, with an rp id hash of `hash` bytes.
fn make_credential_body(hash: usize) -> Vec<u8> {
    let mut body = vec![OP_MAKE_CREDENTIAL];
    put(&mut body, &blobs().public).unwrap();
    put(&mut body, &blobs().private).unwrap();
    body.push(0);
    put(&mut body, &[1; AUTH_BYTES]).unwrap();
    body.push(0);
    put(&mut body, &vec![0x11; hash]).unwrap();
    body
}

/// A `SignWithCredential` body without an unlock index, with a hash and a digest of the given
/// lengths.
fn sign_body(hash: usize, digest: usize) -> Vec<u8> {
    let mut body = vec![OP_SIGN_WITH_CREDENTIAL];
    put(&mut body, &blobs().public).unwrap();
    put(&mut body, &blobs().private).unwrap();
    body.push(0);
    put(&mut body, &[1; AUTH_BYTES]).unwrap();
    for _ in 0..2 {
        put(&mut body, &blobs().public).unwrap();
        put(&mut body, &blobs().private).unwrap();
    }
    put(&mut body, &vec![0x22; hash]).unwrap();
    put(&mut body, &vec![0x33; digest]).unwrap();
    body
}

#[test]
fn a_credential_request_with_a_short_hash_or_digest_is_refused() {
    // The hand-built bodies are right at 32 bytes, so the refusals below are the lengths'.
    assert!(matches!(
        decode_request(&make_credential_body(32)),
        Some(Request::MakeCredential { .. })
    ));
    assert!(matches!(
        decode_request(&sign_body(32, 32)),
        Some(Request::SignWithCredential { .. })
    ));
    for wrong in [0, 31, 33] {
        assert!(decode_request(&make_credential_body(wrong)).is_none());
        assert!(decode_request(&sign_body(wrong, 32)).is_none());
        assert!(decode_request(&sign_body(32, wrong)).is_none());
    }
}

#[test]
fn an_optional_marker_other_than_zero_or_one_is_refused() {
    let unlock_marker = 1 + 2 + blobs().public.len() + 2 + blobs().private.len();
    let site_key_marker = unlock_marker + 1 + 2 + AUTH_BYTES;
    let good = make_credential_body(32);
    assert_eq!(good[unlock_marker], 0);
    assert_eq!(good[site_key_marker], 0);
    for at in [unlock_marker, site_key_marker] {
        for marker in [2_u8, 0xff] {
            let mut bad = good.clone();
            bad[at] = marker;
            assert!(decode_request(&bad).is_none(), "marker {marker} at {at}");
        }
    }
    // The site key marker of the match request too.
    let by_match = encode_request(&Request::MakeCredentialByMatch {
        root: blobs(),
        unlock: unlock(false),
        agent: blobs(),
        agent_auth: auth(3),
        site_key: None,
        rp_id_hash: [0x44; 32],
    })
    .unwrap();
    let marker = by_match.len() - (2 + 32) - 1;
    assert_eq!(by_match[marker], 0);
    let mut bad = by_match.to_vec();
    bad[marker] = 2;
    assert!(decode_request(&bad).is_none());
}

#[test]
fn a_credential_request_with_a_leftover_byte_is_refused() {
    for request in credential_requests() {
        let good = encode_request(&request).unwrap();
        let mut longer = good.to_vec();
        longer.push(0);
        assert!(decode_request(&longer).is_none());
        for length in 0..good.len() {
            assert!(decode_request(&good[..length]).is_none(), "cut at {length}");
        }
    }
}

#[test]
fn credential_and_signature_answers_round_trip_and_a_refusal_is_one_byte() {
    let made = MadeCredential {
        site_key: Blobs {
            public: vec![1; 50],
            private: vec![2; 160],
        },
        key: Blobs {
            public: vec![3; 90],
            private: vec![4; 128],
        },
        public: [0x04; 65],
    };
    let body = encode_credential(&made).unwrap();
    assert_eq!(body[0], STATUS_OK);
    assert_eq!(decode_credential(&body), Some(Ok(made)));
    let signature = [0x5a; 64];
    let body = encode_signature(&signature);
    assert_eq!(body[0], STATUS_OK);
    assert_eq!(decode_signature(&body), Some(Ok(signature)));

    for status in [STATUS_WRONG, STATUS_LOCKED, STATUS_FAILED] {
        assert_eq!(decode_credential(&[status]), Some(Err(status)));
        assert_eq!(decode_signature(&[status]), Some(Err(status)));
    }
    // Nothing else: no body, a bare OK, an unknown status, a short point or signature, a refusal
    // with bytes after it, and a byte too many.
    assert_eq!(decode_credential(&[]), None);
    assert_eq!(decode_signature(&[]), None);
    assert_eq!(decode_credential(&[STATUS_OK]), None);
    assert_eq!(decode_signature(&[STATUS_OK]), None);
    assert_eq!(decode_credential(&[STATUS_FAILED + 1]), None);
    assert_eq!(decode_signature(&[STATUS_WRONG, 0]), None);
    let mut short = vec![STATUS_OK, 0, 63];
    short.extend_from_slice(&[0; 63]);
    assert_eq!(decode_signature(&short), None);
    let mut longer = encode_signature(&signature);
    longer.push(0);
    assert_eq!(decode_signature(&longer), None);
    let good = encode_credential(&MadeCredential {
        site_key: blobs(),
        key: blobs(),
        public: [4; 65],
    })
    .unwrap();
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(decode_credential(&longer), None);
    for length in 1..good.len() {
        assert_eq!(decode_credential(&good[..length]), None, "cut at {length}");
    }
}

#[test]
fn the_largest_credential_request_fits_in_a_frame() {
    // Sizes from swtpm, rounded well up: a root key and K of a few hundred bytes each, A, H and a
    // passkey key (spike 0119: 90 + 128 and 50 + 160 bytes).
    let big = |public: usize, private: usize| Blobs {
        public: vec![1; public],
        private: vec![2; private],
    };
    let request = Request::SignWithCredentialByMatch {
        root: big(600, 400),
        unlock: Unlock {
            key: big(200, 200),
            match_branch: Some([9; 32]),
            ..unlock(true)
        },
        agent: big(200, 200),
        agent_auth: auth(4),
        site_key: big(200, 200),
        key: big(200, 200),
        rp_id_hash: [0x55; 32],
        digest: [0x66; 32],
    };
    let body = encode_request(&request).unwrap();
    assert!(body.len() <= MAX_FRAME, "{} bytes", body.len());
    assert!(write_frame(&mut Vec::new(), &body).is_ok());
}

/// Reads a committed fuzz seed: the seeds are checked here so they cannot drift from the format.
macro_rules! seed {
    ($dir:literal, $name:literal) => {
        &include_bytes!(concat!("../../fuzz/seeds/", $dir, "/", $name))[..]
    };
}

#[test]
fn the_passkey_seeds_decode_as_their_names_say() {
    // The valid requests decode to their kind and have one encoding.
    for (body, op) in [
        (seed!("request", "make_credential"), OP_MAKE_CREDENTIAL),
        (
            seed!("request", "sign_with_credential"),
            OP_SIGN_WITH_CREDENTIAL,
        ),
        (
            seed!("request", "make_credential_by_match"),
            OP_MAKE_CREDENTIAL_BY_MATCH,
        ),
        (
            seed!("request", "sign_with_credential_by_match"),
            OP_SIGN_WITH_CREDENTIAL_BY_MATCH,
        ),
    ] {
        assert_eq!(body[0], op);
        let request = decode_request(body).expect("a valid seed decodes");
        let kind = match request {
            Request::MakeCredential { .. } => OP_MAKE_CREDENTIAL,
            Request::SignWithCredential { .. } => OP_SIGN_WITH_CREDENTIAL,
            Request::MakeCredentialByMatch { .. } => OP_MAKE_CREDENTIAL_BY_MATCH,
            Request::SignWithCredentialByMatch { .. } => OP_SIGN_WITH_CREDENTIAL_BY_MATCH,
            _ => 0,
        };
        assert_eq!(kind, op, "seed for op {op}");
        assert_eq!(&encode_request(&request).unwrap()[..], body);
    }
    // `make_credential` carries both optional fields.
    match decode_request(seed!("request", "make_credential")) {
        Some(Request::MakeCredential {
            unlock, site_key, ..
        }) => assert!(unlock.is_some() && site_key.is_some()),
        _ => panic!("another request"),
    }
    // The broken ones do not decode: a 31-byte hash or digest, a byte too many, a marker of 2.
    for (name, body) in [
        (
            "make_credential_short_hash",
            seed!("request", "make_credential_short_hash"),
        ),
        (
            "sign_with_credential_short_digest",
            seed!("request", "sign_with_credential_short_digest"),
        ),
        (
            "make_credential_by_match_short_hash",
            seed!("request", "make_credential_by_match_short_hash"),
        ),
        (
            "sign_with_credential_by_match_short_digest",
            seed!("request", "sign_with_credential_by_match_short_digest"),
        ),
        (
            "make_credential_leftover_byte",
            seed!("request", "make_credential_leftover_byte"),
        ),
        (
            "sign_with_credential_leftover_byte",
            seed!("request", "sign_with_credential_leftover_byte"),
        ),
        (
            "make_credential_by_match_leftover_byte",
            seed!("request", "make_credential_by_match_leftover_byte"),
        ),
        (
            "sign_with_credential_by_match_leftover_byte",
            seed!("request", "sign_with_credential_by_match_leftover_byte"),
        ),
        (
            "make_credential_marker_two",
            seed!("request", "make_credential_marker_two"),
        ),
        (
            "sign_with_credential_marker_two",
            seed!("request", "sign_with_credential_marker_two"),
        ),
        (
            "make_credential_by_match_marker_two",
            seed!("request", "make_credential_by_match_marker_two"),
        ),
    ] {
        assert!(decode_request(body).is_none(), "{name} decodes");
    }

    // The answers.
    let credential = seed!("response", "credential");
    match decode_credential(credential) {
        Some(Ok(made)) => assert_eq!(encode_credential(&made).as_deref(), Some(credential)),
        other => panic!("credential seed: {other:?}"),
    }
    assert_eq!(
        decode_credential(seed!("response", "credential_short_public")),
        None
    );
    assert_eq!(
        decode_credential(seed!("response", "credential_leftover_byte")),
        None
    );
    let signature = seed!("response", "signature");
    match decode_signature(signature) {
        Some(Ok(sig)) => assert_eq!(encode_signature(&sig), signature),
        other => panic!("signature seed: {other:?}"),
    }
    assert_eq!(decode_signature(seed!("response", "signature_short")), None);
    assert_eq!(
        decode_signature(seed!("response", "signature_leftover_byte")),
        None
    );
}

/// A password of `length` bytes.
fn password(length: usize) -> Password {
    Password::new(Zeroizing::new(vec![0x70; length])).unwrap()
}

/// A request to seal a password.
fn seal(unlock: Option<Unlock>) -> Request {
    Request::SealPassword {
        root: blobs(),
        unlock,
        pin: auth(3),
        password: password(20),
    }
}

/// A request for a sealed password with the PIN.
fn unseal(unlock: Option<Unlock>) -> Request {
    Request::UnsealPassword {
        root: blobs(),
        unlock,
        pin: auth(3),
        sealed: blobs(),
    }
}

/// A request for a sealed password with a match.
fn unseal_by_match() -> Request {
    Request::UnsealPasswordByMatch {
        root: blobs(),
        unlock: unlock(true),
        agent: blobs(),
        agent_auth: auth(4),
        sealed: blobs(),
    }
}

#[test]
fn a_password_of_no_bytes_or_more_than_128_is_refused() {
    for (length, taken) in [(0, false), (1, true), (128, true), (129, false)] {
        let bytes = Zeroizing::new(vec![0x70; length]);
        assert_eq!(Password::new(bytes).is_some(), taken, "{length} bytes");
    }
    // The same limits hold for what comes over the socket: the last field is the password.
    let good = encode_request(&seal(None)).unwrap();
    let before = &good[..good.len() - 22];
    for (length, taken) in [(0_u16, false), (1, true), (128, true), (129, false)] {
        let mut body = before.to_vec();
        body.extend_from_slice(&length.to_be_bytes());
        body.extend(vec![0x70; usize::from(length)]);
        assert_eq!(decode_request(&body).is_some(), taken, "{length} bytes");
    }
}

#[test]
fn each_password_request_survives_the_wire_and_is_exactly_one_request() {
    for request in [
        seal(None),
        seal(Some(unlock(true))),
        unseal(None),
        unseal(Some(unlock(true))),
        unseal_by_match(),
    ] {
        let body = encode_request(&request).unwrap();
        let again = decode_request(&body).expect("one request");
        assert_eq!(
            std::mem::discriminant(&again),
            std::mem::discriminant(&request)
        );
        assert_eq!(encode_request(&again).unwrap(), body);
        for length in 0..body.len() {
            assert!(decode_request(&body[..length]).is_none(), "cut at {length}");
        }
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(decode_request(&longer).is_none(), "a byte too many");
    }
    match decode_request(&encode_request(&seal(None)).unwrap()) {
        Some(Request::SealPassword { password, .. }) => {
            assert_eq!(password.as_bytes(), [0x70; 20])
        }
        _ => panic!("another request"),
    }
}

#[test]
fn a_password_answer_survives_the_wire_and_a_bad_one_is_refused() {
    for length in [1, MAX_PASSWORD] {
        let body = encode_password(&password(length));
        // The buffer was sized up front, so no copy of the password was left behind.
        assert_eq!(body.len(), body.capacity());
        match decode_password(&body) {
            Some(Ok(given)) => assert_eq!(given.as_bytes(), vec![0x70; length]),
            _ => panic!("a password of {length} bytes"),
        }
        assert!(decode_password(&body[..body.len() - 1]).is_none());
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(decode_password(&longer).is_none());
    }
    for status in [STATUS_WRONG, STATUS_LOCKED, STATUS_FAILED] {
        assert!(matches!(decode_password(&[status]), Some(Err(s)) if s == status));
        assert!(decode_password(&[status, 0, 1, 0x70]).is_none());
    }
    assert!(decode_password(&[]).is_none());
    assert!(decode_password(&[STATUS_OK]).is_none(), "no password");
    assert!(
        decode_password(&[STATUS_OK, 0, 0]).is_none(),
        "an empty one"
    );
}

#[test]
fn the_password_seeds_decode_as_their_names_say() {
    for (body, op) in [
        (seed!("request", "seal_password"), OP_SEAL_PASSWORD),
        (seed!("request", "unseal_password"), OP_UNSEAL_PASSWORD),
        (
            seed!("request", "unseal_password_by_match"),
            OP_UNSEAL_PASSWORD_BY_MATCH,
        ),
    ] {
        assert_eq!(body[0], op);
        let request = decode_request(body).expect("a valid seed decodes");
        assert_eq!(&encode_request(&request).unwrap()[..], body);
    }
    assert!(decode_request(seed!("request", "seal_password_129_bytes")).is_none());
    assert!(matches!(
        decode_password(seed!("response", "password")),
        Some(Ok(_))
    ));
    assert!(decode_password(seed!("response", "password_129_bytes")).is_none());
}

#[test]
fn the_wait_is_the_longest_time_until_one_more_try() {
    let limits = |counted, max_tries| TpmLimits {
        counted,
        max_tries,
        interval_secs: 7200,
        recovery_secs: 86_400,
    };
    // With room for a wrong try nothing is held back.
    assert_eq!(limits(0, 32).held_back_secs(), None);
    assert_eq!(limits(30, 32).held_back_secs(), None);
    // One short of the limit: the TPM has to forget one try.
    assert_eq!(limits(31, 32).held_back_secs(), Some(7200));
    // At the limit the TPM itself is locked, and forgets a try at the same pace. Its recovery time is
    // about its administration password and does not matter here.
    assert_eq!(limits(32, 32).held_back_secs(), Some(2 * 7200));
    assert_eq!(limits(33, 32).held_back_secs(), Some(3 * 7200));
    // A TPM that says nothing useful holds everything back, and never for no time at all.
    let silent = TpmLimits {
        counted: 0,
        max_tries: 0,
        interval_secs: 0,
        recovery_secs: 0,
    };
    assert_eq!(silent.held_back_secs(), Some(1));
}

#[test]
fn the_pin_is_paused_at_half_of_the_tpms_tries_rounded_up() {
    let limits = |counted, max_tries| TpmLimits {
        counted,
        max_tries,
        interval_secs: 7200,
        recovery_secs: 86_400,
    };
    for (max_tries, pause_at) in [(32, 16), (3, 2), (4, 2), (5, 3)] {
        let last = limits(pause_at - 1, max_tries);
        assert_eq!(last.paused_secs(), None, "{max_tries}");
        assert_eq!(last.tries_before_pause(), Some(1), "{max_tries}");
        let paused = limits(pause_at, max_tries);
        assert_eq!(paused.paused_secs(), Some(7200), "{max_tries}");
        assert_eq!(paused.tries_before_pause(), None, "{max_tries}");
    }
    assert_eq!(limits(0, 32).tries_before_pause(), Some(16));
    // Every try above the last allowed one has to be forgotten, also those of the provider's stop.
    assert_eq!(limits(20, 32).paused_secs(), Some(5 * 7200));
    assert_eq!(limits(31, 32).paused_secs(), Some(16 * 7200));
    // One that has locked itself forgets at the same pace.
    assert_eq!(limits(32, 32).paused_secs(), Some(17 * 7200));
    // One that allows no try, or a single one, is held back by the provider in any case.
    assert_eq!(limits(0, 0).tries_before_pause(), None);
    assert_eq!(limits(0, 1).paused_secs(), Some(7200));
    assert_eq!(
        TpmLimits {
            interval_secs: 0,
            ..limits(16, 32)
        }
        .paused_secs(),
        Some(1)
    );
    assert_eq!(limits(u32::MAX, u32::MAX).paused_secs(), Some(u32::MAX));
}
