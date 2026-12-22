use std::collections::HashMap;

use ciborium::Value as C;
use zbus::{OwnedVariant, Variant};

use super::*;

/// A CTAP2 message: the command byte, then `body` as CBOR.
fn msg(cmd: u8, body: &C) -> Vec<u8> {
    let mut out = vec![cmd];
    ciborium::ser::into_writer(body, &mut out).expect("encodes");
    out
}

/// A CBOR map with integer keys.
fn imap(entries: Vec<(i64, C)>) -> C {
    C::Map(entries.into_iter().map(|(k, v)| (C::from(k), v)).collect())
}

/// A CBOR map with text keys.
fn tmap(entries: Vec<(&str, C)>) -> C {
    C::Map(
        entries
            .into_iter()
            .map(|(k, v)| (C::Text(k.into()), v))
            .collect(),
    )
}

/// A credential descriptor.
fn desc(kind: &str, id: &[u8]) -> C {
    tmap(vec![
        ("type", C::Text(kind.into())),
        ("id", C::Bytes(id.to_vec())),
    ])
}

/// The smallest valid makeCredential body, with `extra` entries added.
fn make_credential(extra: Vec<(i64, C)>) -> Vec<u8> {
    let mut e = vec![
        (1, C::Bytes(vec![1; 32])),
        (2, tmap(vec![("id", C::Text("example.com".into()))])),
        (3, tmap(vec![("id", C::Bytes(vec![2; 16]))])),
        (
            4,
            C::Array(vec![tmap(vec![
                ("alg", C::from(-7)),
                ("type", C::Text("public-key".into())),
            ])]),
        ),
    ];
    e.extend(extra);
    msg(MAKE_CREDENTIAL, &imap(e))
}

/// The smallest valid getAssertion body, with `extra` entries added.
fn get_assertion(extra: Vec<(i64, C)>) -> Vec<u8> {
    let mut e = vec![
        (1, C::Text("example.com".into())),
        (2, C::Bytes(vec![1; 32])),
    ];
    e.extend(extra);
    msg(GET_ASSERTION, &imap(e))
}

/// The params of a decoded makeCredential.
fn mc(message: &[u8]) -> Params {
    match decode(message) {
        Ok(Request::MakeCredential(p)) => p,
        other => panic!("expected makeCredential, got {other:?}"),
    }
}

/// The params of a decoded getAssertion.
fn ga(message: &[u8]) -> Params {
    match decode(message) {
        Ok(Request::GetAssertion(p)) => p,
        other => panic!("expected getAssertion, got {other:?}"),
    }
}

/// An answer map for the encoders.
fn answer(entries: Vec<(&str, Variant<'static>)>) -> HashMap<String, OwnedVariant> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), OwnedVariant::try_from(v).expect("no fds")))
        .collect()
}

/// Decodes a CBOR answer after its status byte.
fn cbor(answer: &[u8]) -> C {
    assert_eq!(answer[0], 0, "status");
    ciborium::de::from_reader(&answer[1..]).expect("well-formed")
}

#[test]
fn get_info_has_no_params() {
    assert_eq!(decode(&[GET_INFO]), Ok(Request::GetInfo));
    assert_eq!(decode(&[GET_INFO, 0xA0]), Err(ERR_INVALID_LENGTH));
    assert_eq!(decode(&[]), Err(ERR_INVALID_LENGTH));
}

#[test]
fn make_credential_maps_every_key_of_the_table() {
    let message = msg(
        MAKE_CREDENTIAL,
        &imap(vec![
            (1, C::Bytes(vec![1; 32])),
            (
                2,
                tmap(vec![
                    ("id", C::Text("example.com".into())),
                    ("name", C::Text("Example".into())),
                ]),
            ),
            (
                3,
                tmap(vec![
                    ("id", C::Bytes(vec![2; 16])),
                    ("name", C::Text("alice".into())),
                    ("displayName", C::Text("Alice".into())),
                ]),
            ),
            (
                4,
                C::Array(vec![
                    tmap(vec![
                        ("alg", C::from(-7)),
                        ("type", C::Text("public-key".into())),
                    ]),
                    tmap(vec![
                        ("alg", C::from(-257)),
                        ("type", C::Text("public-key".into())),
                    ]),
                ]),
            ),
            (5, C::Array(vec![desc("public-key", &[3; 20])])),
            (6, tmap(vec![("credProtect", C::from(2))])),
            (7, tmap(vec![("rk", C::Bool(true)), ("uv", C::Bool(true))])),
            (8, C::Bytes(vec![])),
            (10, C::from(1)),
        ]),
    );
    let p = mc(&message);
    assert_eq!(p["client_data_hash"], Variant::from(vec![1u8; 32]));
    assert_eq!(p["rp_id"], Variant::from("example.com"));
    assert_eq!(p["rp_name"], Variant::from("Example"));
    assert_eq!(p["user_id"], Variant::from(vec![2u8; 16]));
    assert_eq!(p["user_name"], Variant::from("alice"));
    assert_eq!(p["user_display_name"], Variant::from("Alice"));
    assert_eq!(p["algorithms"], Variant::from(vec![-7i64, -257]));
    assert_eq!(p["exclude_list"], Variant::from(vec![vec![3u8; 20]]));
    assert_eq!(
        p["extensions"],
        Variant::from(vec!["credProtect".to_owned()])
    );
    assert_eq!(p["rk"], Variant::from(true));
    assert_eq!(p["up"], Variant::from(true));
    assert_eq!(p["uv"], Variant::from(true));
    assert_eq!(p["pin_uv_auth_param"], Variant::from(Vec::<u8>::new()));
    assert_eq!(p["enterprise_attestation"], Variant::from(1u32));
    assert_eq!(p.len(), 14);
}

#[test]
fn get_assertion_maps_every_key_of_the_table() {
    let p = ga(&get_assertion(vec![
        (3, C::Array(vec![desc("public-key", &[4; 32])])),
        (4, tmap(vec![("hmac-secret", C::Bool(true))])),
        (5, tmap(vec![("up", C::Bool(false)), ("uv", C::Bool(true))])),
        (6, C::Bytes(vec![5; 16])),
    ]));
    assert_eq!(p["rp_id"], Variant::from("example.com"));
    assert_eq!(p["client_data_hash"], Variant::from(vec![1u8; 32]));
    assert_eq!(p["allow_list"], Variant::from(vec![vec![4u8; 32]]));
    assert_eq!(
        p["extensions"],
        Variant::from(vec!["hmac-secret".to_owned()])
    );
    assert_eq!(p["up"], Variant::from(false));
    assert_eq!(p["uv"], Variant::from(true));
    assert_eq!(p["pin_uv_auth_param"], Variant::from(vec![5u8; 16]));
    assert_eq!(p.len(), 7);
}

#[test]
fn get_assertion_byte_exact_vector() {
    // Hand-encoded (RFC 8949): command 0x02, map(2) {1: "example.com", 2: bytes(32) of 0x11}.
    let mut v = vec![0x02, 0xA2, 0x01, 0x6B];
    v.extend_from_slice(b"example.com");
    v.extend_from_slice(&[0x02, 0x58, 0x20]);
    v.extend_from_slice(&[0x11; 32]);
    let p = ga(&v);
    assert_eq!(p["rp_id"], Variant::from("example.com"));
    assert_eq!(p["client_data_hash"], Variant::from(vec![0x11u8; 32]));
    assert_eq!(p["allow_list"], Variant::from(Vec::<Vec<u8>>::new()));
}

#[test]
fn options_get_their_spec_defaults_when_absent() {
    let p = mc(&make_credential(vec![]));
    assert_eq!(p["rk"], Variant::from(false));
    assert_eq!(p["up"], Variant::from(true));
    assert_eq!(p["uv"], Variant::from(false));
    assert_eq!(p["exclude_list"], Variant::from(Vec::<Vec<u8>>::new()));
    assert_eq!(p["extensions"], Variant::from(Vec::<String>::new()));
    assert!(!p.contains_key("rp_name"));
    assert!(!p.contains_key("pin_uv_auth_param"));
    assert!(!p.contains_key("enterprise_attestation"));
    let p = ga(&get_assertion(vec![]));
    assert_eq!(p["up"], Variant::from(true));
    assert_eq!(p["uv"], Variant::from(false));
}

#[test]
fn only_public_key_algorithms_and_descriptors_are_passed() {
    let p = mc(&make_credential(vec![(
        5,
        C::Array(vec![desc("other", &[9; 8]), desc("public-key", &[3; 8])]),
    )]));
    assert_eq!(p["exclude_list"], Variant::from(vec![vec![3u8; 8]]));
    let message = msg(
        MAKE_CREDENTIAL,
        &imap(vec![
            (1, C::Bytes(vec![1; 32])),
            (2, tmap(vec![("id", C::Text("example.com".into()))])),
            (3, tmap(vec![("id", C::Bytes(vec![2; 16]))])),
            (
                4,
                C::Array(vec![
                    tmap(vec![("alg", C::from(-8)), ("type", C::Text("x".into()))]),
                    tmap(vec![
                        ("alg", C::from(-7)),
                        ("type", C::Text("public-key".into())),
                    ]),
                ]),
            ),
        ]),
    );
    assert_eq!(mc(&message)["algorithms"], Variant::from(vec![-7i64]));
}

#[test]
fn a_client_data_hash_of_31_or_33_bytes_is_invalid_parameter() {
    for len in [31, 33] {
        let message = msg(
            GET_ASSERTION,
            &imap(vec![
                (1, C::Text("example.com".into())),
                (2, C::Bytes(vec![1; len])),
            ]),
        );
        assert_eq!(decode(&message), Err(ERR_INVALID_PARAMETER), "length {len}");
    }
}

#[test]
fn a_user_id_of_0_or_65_bytes_is_invalid_parameter() {
    for len in [0, 65] {
        let message = msg(
            MAKE_CREDENTIAL,
            &imap(vec![
                (1, C::Bytes(vec![1; 32])),
                (2, tmap(vec![("id", C::Text("example.com".into()))])),
                (3, tmap(vec![("id", C::Bytes(vec![2; len]))])),
                (4, C::Array(vec![])),
            ]),
        );
        assert_eq!(decode(&message), Err(ERR_INVALID_PARAMETER), "length {len}");
    }
}

#[test]
fn a_missing_rp_id_is_missing_parameter() {
    let message = msg(
        MAKE_CREDENTIAL,
        &imap(vec![
            (1, C::Bytes(vec![1; 32])),
            (2, tmap(vec![("name", C::Text("Example".into()))])),
            (3, tmap(vec![("id", C::Bytes(vec![2; 16]))])),
            (4, C::Array(vec![])),
        ]),
    );
    assert_eq!(decode(&message), Err(ERR_MISSING_PARAMETER));
    let message = msg(GET_ASSERTION, &imap(vec![(2, C::Bytes(vec![1; 32]))]));
    assert_eq!(decode(&message), Err(ERR_MISSING_PARAMETER));
}

#[test]
fn a_text_where_bytes_belong_is_unexpected_type() {
    let message = msg(
        GET_ASSERTION,
        &imap(vec![
            (1, C::Text("example.com".into())),
            (2, C::Text("not bytes".into())),
        ]),
    );
    assert_eq!(decode(&message), Err(ERR_CBOR_UNEXPECTED_TYPE));
    let message = msg(GET_ASSERTION, &tmap(vec![("1", C::Text("x".into()))]));
    assert_eq!(decode(&message), Err(ERR_CBOR_UNEXPECTED_TYPE));
}

/// P-22 (`docs/security/properties.md`): a request cut short anywhere is refused, and one with any
/// single byte changed to any value is answered or refused, never a panic. The fuzz target
/// `ctap2_decode` tries what this list does not.
#[test]
fn malformed_ctap_request_is_refused() {
    for whole in [make_credential(vec![]), get_assertion(vec![])] {
        assert!(decode(&whole).is_ok());
        for length in 0..whole.len() {
            assert!(decode(&whole[..length]).is_err(), "cut to {length} bytes");
        }
        for at in 0..whole.len() {
            for value in 0..=u8::MAX {
                let mut changed = whole.clone();
                changed[at] = value;
                let _ = decode(&changed);
            }
        }
    }
}

#[test]
fn truncated_cbor_trailing_bytes_and_a_non_map_are_invalid_cbor() {
    let whole = get_assertion(vec![]);
    assert_eq!(decode(&whole[..whole.len() - 1]), Err(ERR_INVALID_CBOR));
    let mut trailing = whole.clone();
    trailing.push(0x00);
    assert_eq!(decode(&trailing), Err(ERR_INVALID_CBOR));
    assert_eq!(
        decode(&msg(GET_ASSERTION, &C::Array(vec![]))),
        Err(ERR_INVALID_CBOR)
    );
    assert_eq!(decode(&[GET_ASSERTION]), Err(ERR_INVALID_CBOR));
    // A key twice is not CTAP2 canonical CBOR.
    let twice = msg(
        GET_ASSERTION,
        &imap(vec![
            (1, C::Text("a.example".into())),
            (1, C::Text("b.example".into())),
            (2, C::Bytes(vec![1; 32])),
        ]),
    );
    assert_eq!(decode(&twice), Err(ERR_INVALID_CBOR));
}

#[test]
fn nesting_deeper_than_8_is_refused_without_a_panic() {
    // An unknown key whose value is 8 arrays deep, inside the top-level map: 9 levels.
    let mut deep = C::Null;
    for _ in 0..8 {
        deep = C::Array(vec![deep]);
    }
    assert_eq!(
        decode(&get_assertion(vec![(99, deep)])),
        Err(ERR_INVALID_CBOR)
    );
    // 7 000 nested arrays, written by hand: within the 7609-byte limit, far past the depth.
    let mut bomb = vec![GET_ASSERTION];
    bomb.extend(std::iter::repeat_n(0x81, 7_000));
    bomb.push(0xF6);
    assert_eq!(decode(&bomb), Err(ERR_INVALID_CBOR));
    // 8 levels, the deepest a request may go, are accepted.
    let mut ok = C::Null;
    for _ in 0..7 {
        ok = C::Array(vec![ok]);
    }
    assert!(decode(&get_assertion(vec![(99, ok)])).is_ok());
}

#[test]
fn a_message_longer_than_7609_bytes_is_invalid_parameter() {
    let mut long = get_assertion(vec![]);
    long.resize(crate::ctaphid::MAX_MESSAGE + 1, 0);
    assert_eq!(decode(&long), Err(ERR_INVALID_PARAMETER));
}

#[test]
fn unknown_keys_are_ignored() {
    let p = ga(&get_assertion(vec![
        (7, C::Text("pinUvAuthProtocol stand-in".into())),
        (100, tmap(vec![("x", C::Null)])),
        (5, tmap(vec![("future", C::Text("x".into()))])),
    ]));
    assert_eq!(p.len(), 6);
}

#[test]
fn client_pin_reset_and_unknown_commands_are_invalid_command() {
    for cmd in [0x03, 0x06, 0x07, 0x08, 0x0A, 0x0B, 0x40, 0xFF] {
        assert_eq!(decode(&[cmd, 0xA0]), Err(ERR_INVALID_COMMAND), "{cmd:#x}");
    }
}

#[test]
fn a_non_zero_status_is_sent_alone() {
    let full = answer(vec![
        ("fmt", Variant::from("none")),
        ("auth_data", Variant::from(vec![0u8; 37])),
    ]);
    assert_eq!(encode_make_credential(0x27, &full), Ok(vec![0x27]));
    assert_eq!(encode_get_assertion(0x2E, &HashMap::new()), Ok(vec![0x2E]));
}

#[test]
fn info_encodes_canonically_with_the_spec_keys() {
    // The getInfo answer of the spike 0094 prototype, CTAP2 canonical CBOR, encoded by hand.
    let mut options = HashMap::new();
    options.insert("up".to_owned(), true);
    options.insert("plat".to_owned(), false);
    options.insert("rk".to_owned(), false);
    let info = answer(vec![
        ("versions", Variant::from(vec!["FIDO_2_0".to_owned()])),
        ("aaguid", Variant::from(vec![0u8; 16])),
        ("options", Variant::from(options)),
        ("max_msg_size", Variant::from(1200u32)),
    ]);
    let mut want = vec![0x00, 0xA4, 0x01, 0x81, 0x68];
    want.extend_from_slice(b"FIDO_2_0");
    want.extend_from_slice(&[0x03, 0x50]);
    want.extend_from_slice(&[0; 16]);
    want.extend_from_slice(&[0x04, 0xA3, 0x62, b'r', b'k', 0xF4, 0x62, b'u', b'p', 0xF5]);
    want.extend_from_slice(&[0x64, b'p', b'l', b'a', b't', 0xF4, 0x05, 0x19, 0x04, 0xB0]);
    assert_eq!(encode_info(&info), Ok(want));

    let full = answer(vec![
        ("versions", Variant::from(vec!["FIDO_2_0".to_owned()])),
        ("extensions", Variant::from(vec!["credProtect".to_owned()])),
        ("aaguid", Variant::from(vec![7u8; 16])),
        ("transports", Variant::from(vec!["usb".to_owned()])),
        ("algorithms", Variant::from(vec![-7i64])),
    ]);
    let got = cbor(&encode_info(&full).expect("encodes"));
    let C::Map(entries) = got else {
        panic!("not a map")
    };
    let keys: Vec<C> = entries.iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(
        keys,
        vec![C::from(1), C::from(2), C::from(3), C::from(9), C::from(10)]
    );
    assert_eq!(
        entries[4].1,
        C::Array(vec![tmap(vec![
            ("alg", C::from(-7)),
            ("type", C::Text("public-key".into()))
        ])])
    );
    // No empty extensions entry, and the required keys are required.
    let bare = answer(vec![
        ("versions", Variant::from(vec!["FIDO_2_1".to_owned()])),
        ("extensions", Variant::from(Vec::<String>::new())),
        ("aaguid", Variant::from(vec![0u8; 16])),
    ]);
    assert_eq!(
        cbor(&encode_info(&bare).expect("encodes")),
        imap(vec![
            (1, C::Array(vec![C::Text("FIDO_2_1".into())])),
            (3, C::Bytes(vec![0; 16]))
        ])
    );
    let short = answer(vec![
        ("versions", Variant::from(vec!["FIDO_2_1".to_owned()])),
        ("aaguid", Variant::from(vec![0u8; 15])),
    ]);
    assert_eq!(encode_info(&short), Err(ERR_OTHER));
}

#[test]
fn make_credential_result_encodes_none_and_packed() {
    let none = answer(vec![
        ("fmt", Variant::from("none")),
        ("auth_data", Variant::from(vec![9u8; 37])),
    ]);
    assert_eq!(
        cbor(&encode_make_credential(0, &none).expect("encodes")),
        imap(vec![
            (1, C::Text("none".into())),
            (2, C::Bytes(vec![9; 37])),
            (3, C::Map(vec![]))
        ])
    );
    let packed = answer(vec![
        ("fmt", Variant::from("packed")),
        ("auth_data", Variant::from(vec![9u8; 37])),
        ("att_alg", Variant::from(-7i64)),
        ("att_sig", Variant::from(vec![8u8; 70])),
    ]);
    assert_eq!(
        cbor(&encode_make_credential(0, &packed).expect("encodes")),
        imap(vec![
            (1, C::Text("packed".into())),
            (2, C::Bytes(vec![9; 37])),
            (
                3,
                tmap(vec![("alg", C::from(-7)), ("sig", C::Bytes(vec![8; 70]))])
            )
        ])
    );
    let other = answer(vec![
        ("fmt", Variant::from("tpm")),
        ("auth_data", Variant::from(vec![9u8; 37])),
    ]);
    assert_eq!(encode_make_credential(0, &other), Err(ERR_OTHER));
}

#[test]
fn get_assertion_result_never_has_number_of_credentials() {
    let result = answer(vec![
        ("credential_id", Variant::from(vec![1u8; 16])),
        ("auth_data", Variant::from(vec![2u8; 37])),
        ("signature", Variant::from(vec![3u8; 70])),
        ("user_id", Variant::from(vec![4u8; 8])),
        ("user_name", Variant::from("alice")),
        ("user_display_name", Variant::from("Alice")),
        ("number_of_credentials", Variant::from(3u32)),
    ]);
    assert_eq!(
        cbor(&encode_get_assertion(0, &result).expect("encodes")),
        imap(vec![
            (1, desc_canonical(&[1; 16])),
            (2, C::Bytes(vec![2; 37])),
            (3, C::Bytes(vec![3; 70])),
            (
                4,
                tmap(vec![
                    ("id", C::Bytes(vec![4; 8])),
                    ("name", C::Text("alice".into())),
                    ("displayName", C::Text("Alice".into()))
                ])
            )
        ])
    );
}

/// A credential descriptor in canonical key order: "id" before "type".
fn desc_canonical(id: &[u8]) -> C {
    tmap(vec![
        ("id", C::Bytes(id.to_vec())),
        ("type", C::Text("public-key".into())),
    ])
}

#[test]
fn a_result_missing_a_required_key_is_0x7f() {
    let no_auth = answer(vec![("fmt", Variant::from("none"))]);
    assert_eq!(encode_make_credential(0, &no_auth), Err(ERR_OTHER));
    let no_sig = answer(vec![
        ("credential_id", Variant::from(vec![1u8; 16])),
        ("auth_data", Variant::from(vec![2u8; 37])),
    ]);
    assert_eq!(encode_get_assertion(0, &no_sig), Err(ERR_OTHER));
    let wrong_type = answer(vec![
        ("credential_id", Variant::from("text")),
        ("auth_data", Variant::from(vec![2u8; 37])),
        ("signature", Variant::from(vec![3u8; 70])),
    ]);
    assert_eq!(encode_get_assertion(0, &wrong_type), Err(ERR_OTHER));
    let packed_without_sig = answer(vec![
        ("fmt", Variant::from("packed")),
        ("auth_data", Variant::from(vec![9u8; 37])),
        ("att_alg", Variant::from(-7i64)),
    ]);
    assert_eq!(
        encode_make_credential(0, &packed_without_sig),
        Err(ERR_OTHER)
    );
    assert_eq!(encode_info(&HashMap::new()), Err(ERR_OTHER));
}
