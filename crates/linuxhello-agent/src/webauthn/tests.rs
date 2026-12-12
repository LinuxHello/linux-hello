//! Tests of the WebAuthn byte formats.

use sha2::{Digest, Sha256};

use super::*;

fn b(public: usize, private: usize, fill: u8) -> Blobs {
    Blobs {
        public: vec![fill; public],
        private: vec![fill.wrapping_add(1); private],
    }
}

/// Blobs of the sizes spike 0119 measured on swtpm.
fn site_key() -> Blobs {
    b(50, 160, 0x30)
}

fn key() -> Blobs {
    b(90, 128, 0x40)
}

fn point() -> [u8; 65] {
    let mut point = [0; 65];
    point[0] = 0x04;
    for (i, byte) in point[1..].iter_mut().enumerate() {
        *byte = i as u8;
    }
    point
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn rp_id_hash_is_sha256_of_the_id() {
    assert_eq!(
        hex(&rp_id_hash("example.com")),
        "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947"
    );
}

#[test]
fn a_credential_id_round_trips_and_has_one_encoding() {
    let id = encode_credential_id(&site_key(), &key()).expect("fits");
    assert_eq!(id[0], 1);
    assert_eq!(id.len(), 1 + 4 * 2 + 50 + 160 + 90 + 128);
    let (site, k) = decode_credential_id(&id).expect("decodes");
    assert_eq!((site, k), (site_key(), key()));
    // Empty parts are a valid encoding too, and still only one.
    let empty = Blobs {
        public: Vec::new(),
        private: Vec::new(),
    };
    let id = encode_credential_id(&empty, &empty).unwrap();
    assert_eq!(id, [1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(decode_credential_id(&id), Some((empty.clone(), empty)));
}

#[test]
fn a_credential_id_that_is_not_exactly_one_is_refused() {
    let good = encode_credential_id(&site_key(), &key()).unwrap();
    for version in [0_u8, 2, 0xff] {
        let mut bad = good.clone();
        bad[0] = version;
        assert_eq!(decode_credential_id(&bad), None, "version {version}");
    }
    for length in 0..good.len() {
        assert_eq!(
            decode_credential_id(&good[..length]),
            None,
            "cut at {length}"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(decode_credential_id(&longer), None);
    // The last field says it is longer than what is left.
    let mut past = good.clone();
    let last = past.len() - 128 - 2;
    past[last..last + 2].copy_from_slice(&129_u16.to_be_bytes());
    assert_eq!(decode_credential_id(&past), None);
}

#[test]
fn a_credential_id_over_the_limit_is_refused() {
    // 1 + 8 + 1015 = 1024 bytes: one over.
    let big = b(500, 515, 1);
    assert_eq!(encode_credential_id(&big, &b(0, 0, 0)), None);
    let just = b(500, 514, 1);
    let id = encode_credential_id(&just, &b(0, 0, 0)).expect("1023 bytes fit");
    assert_eq!(id.len(), MAX_CREDENTIAL_ID);
    assert!(decode_credential_id(&id).is_some());
    // Hand-built: the right shape, one byte over.
    let mut over = vec![1];
    over.extend_from_slice(&501_u16.to_be_bytes());
    over.extend_from_slice(&[1; 501]);
    over.extend_from_slice(&514_u16.to_be_bytes());
    over.extend_from_slice(&[2; 514]);
    over.extend_from_slice(&[0; 4]);
    assert_eq!(over.len(), MAX_CREDENTIAL_ID + 1);
    assert_eq!(decode_credential_id(&over), None);
}

#[test]
fn the_cose_key_is_es256_and_carries_the_point() {
    let p = point();
    let cose = cose_es256(&p).expect("uncompressed");
    assert_eq!(
        cose[..10],
        [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]
    );
    assert_eq!(cose[10..42], p[1..33]);
    assert_eq!(cose[42..45], [0x22, 0x58, 0x20]);
    assert_eq!(cose[45..], p[33..]);
    for first in [0x00_u8, 0x02, 0x03, 0x05] {
        let mut bad = p;
        bad[0] = first;
        assert_eq!(cose_es256(&bad), None);
    }
}

#[test]
fn assertion_auth_data_is_hash_flags_and_a_zero_count() {
    let hash = rp_id_hash("example.com");
    let data = assertion_auth_data(&hash, FLAG_UP | FLAG_UV);
    assert_eq!(data.len(), 37);
    assert_eq!(data[..32], hash);
    assert_eq!(data[32], FLAG_UP | FLAG_UV);
    assert_eq!(data[33..], [0, 0, 0, 0]);
}

#[test]
fn creation_auth_data_carries_the_credential() {
    let hash = rp_id_hash("example.com");
    let id = encode_credential_id(&site_key(), &key()).unwrap();
    let p = point();
    let data = creation_auth_data(&hash, FLAG_UP, &id, &p).expect("fits");
    assert_eq!(data.len(), 37 + 16 + 2 + id.len() + 77);
    assert_eq!(data[..32], hash);
    assert_eq!(data[32], FLAG_UP | FLAG_AT, "AT is set by the function");
    assert_eq!(data[33..37], [0, 0, 0, 0]);
    assert_eq!(data[37..53], [0; 16], "the AAGUID is zero");
    assert_eq!(data[53..55], (id.len() as u16).to_be_bytes());
    assert_eq!(data[55..55 + id.len()], id[..]);
    assert_eq!(data[55 + id.len()..], cose_es256(&p).unwrap());

    let mut compressed = p;
    compressed[0] = 0x02;
    assert_eq!(creation_auth_data(&hash, FLAG_UP, &id, &compressed), None);
    assert_eq!(
        creation_auth_data(&hash, FLAG_UP, &[1; MAX_CREDENTIAL_ID + 1], &p),
        None
    );
}

#[test]
fn the_signed_digest_is_sha256_of_auth_data_and_client_data_hash() {
    let data = assertion_auth_data(&rp_id_hash("example.com"), FLAG_UP);
    let client = [0x5c; 32];
    let mut both = data.to_vec();
    both.extend_from_slice(&client);
    let expected: [u8; 32] = Sha256::digest(&both).into();
    assert_eq!(signed_digest(&data, &client), expected);
}

#[test]
fn der_signature_is_minimal() {
    let mut rs = [0; 64];
    rs[31] = 1;
    rs[63] = 0x80;
    assert_eq!(
        der_signature(&rs),
        [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]
    );
    // Zero is one zero byte.
    assert_eq!(
        der_signature(&[0; 64]),
        [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]
    );
    // Full width with the high bit set: a leading zero each, 33 bytes per integer.
    let full = [0xff; 64];
    let der = der_signature(&full);
    assert_eq!(der.len(), 2 + 2 * (2 + 33));
    assert_eq!(der[..4], [0x30, 70, 0x02, 33]);
    assert_eq!(der[4], 0x00);
    assert_eq!(der[37..39], [0x02, 33]);
    // Full width without the high bit: no padding.
    let plain = [0x7f; 64];
    let der = der_signature(&plain);
    assert_eq!(der[..4], [0x30, 68, 0x02, 32]);
    assert_eq!(usize::from(der[1]), der.len() - 2);
    // Leading zeros are stripped down to the first byte that matters.
    let mut lead = [0; 64];
    lead[30] = 0x01;
    lead[31] = 0x02;
    lead[32..].copy_from_slice(&[0x11; 32]);
    let der = der_signature(&lead);
    assert_eq!(der[2..6], [0x02, 0x02, 0x01, 0x02]);
}
