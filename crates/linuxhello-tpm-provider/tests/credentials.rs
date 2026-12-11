//! Passkey keys against a software TPM (swtpm): a key made for one relying party signs for it, and
//! the TPM itself refuses it for any other (P-03, spike 0119). The root key is opened with the PIN
//! here; opening it through a fingerprint or face match is #582.
//!
//! Each test starts its own swtpm with an empty state. Without `swtpm` the tests say so and return;
//! set `LH_REQUIRE_SWTPM=1` (CI does) to make its absence a failure. There is no hardware TPM here:
//! what a real chip does is not tested.

use linuxhello_tpm_provider::keys::{Credential, TpmError, AUTH_BYTES};
use linuxhello_tpm_provider::testing::SoftTpm;

/// An authorisation value of 32 bytes made of `b`.
fn auth(b: u8) -> [u8; AUTH_BYTES] {
    [b; AUTH_BYTES]
}

/// The SHA-256 of a relying party id, as CTAP sends it: here just 32 bytes made of `b`.
fn rp(b: u8) -> [u8; 32] {
    [b; 32]
}

/// A digest to sign.
const DIGEST: [u8; 32] = [0x5a; 32];

#[test]
fn a_passkey_key_signs_for_its_own_relying_party() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&auth(7)).unwrap();
    let made: Credential = tpm
        .make_credential(&root, None, &auth(7), None, &rp(1))
        .unwrap()
        .expect("the right PIN makes a key");
    assert_eq!(made.public[0], 0x04, "an uncompressed point");
    let signature = tpm
        .sign_with_credential(
            &root,
            None,
            &auth(7),
            &made.site_key,
            &made.key,
            &rp(1),
            &DIGEST,
        )
        .unwrap()
        .expect("the right PIN signs");
    assert_eq!(
        tpm.verify_credential_signature(&made.public, &DIGEST, &signature),
        Ok(true)
    );
    assert_eq!(
        tpm.verify_credential_signature(&made.public, &[0xa5; 32], &signature),
        Ok(false),
        "the signature is over this digest and no other"
    );
}

#[test]
fn credential_for_another_relying_party_is_never_returned() {
    // P-03: the key's password is derived from its relying party inside the TPM, so the TPM refuses
    // it for any other, whatever the code asks.
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&auth(7)).unwrap();
    let made = tpm
        .make_credential(&root, None, &auth(7), None, &rp(1))
        .unwrap()
        .unwrap();
    let other = tpm.sign_with_credential(
        &root,
        None,
        &auth(7),
        &made.site_key,
        &made.key,
        &rp(2),
        &DIGEST,
    );
    assert!(matches!(other, Err(TpmError::Failed(_))), "{other:?}");
}

#[test]
fn a_refusal_for_another_relying_party_does_not_count_in_the_lockout() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&auth(7)).unwrap();
    let made = tpm
        .make_credential(&root, None, &auth(7), None, &rp(1))
        .unwrap()
        .unwrap();
    let before = tpm.counters().unwrap();
    for _ in 0..3 {
        let refused = tpm.sign_with_credential(
            &root,
            None,
            &auth(7),
            &made.site_key,
            &made.key,
            &rp(2),
            &DIGEST,
        );
        assert!(refused.is_err());
    }
    assert_eq!(tpm.counters().unwrap(), before, "the passkey key is noDA");
}

#[test]
fn a_wrong_pin_makes_no_passkey_and_signs_nothing() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&auth(7)).unwrap();
    assert!(matches!(
        tpm.make_credential(&root, None, &auth(8), None, &rp(1)),
        Ok(None)
    ));
    let made = tpm
        .make_credential(&root, None, &auth(7), None, &rp(1))
        .unwrap()
        .unwrap();
    assert_eq!(
        tpm.sign_with_credential(
            &root,
            None,
            &auth(8),
            &made.site_key,
            &made.key,
            &rp(1),
            &DIGEST
        ),
        Ok(None)
    );
}

#[test]
fn the_site_key_is_made_once_and_kept() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let root = tpm.enrol(&auth(7)).unwrap();
    let first = tpm
        .make_credential(&root, None, &auth(7), None, &rp(1))
        .unwrap()
        .unwrap();
    let second = tpm
        .make_credential(&root, None, &auth(7), Some(&first.site_key), &rp(2))
        .unwrap()
        .unwrap();
    assert_eq!(second.site_key, first.site_key);
    assert_ne!(second.key, first.key);
    for (made, site) in [(&first, rp(1)), (&second, rp(2))] {
        let signature = tpm
            .sign_with_credential(
                &root,
                None,
                &auth(7),
                &first.site_key,
                &made.key,
                &site,
                &DIGEST,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            tpm.verify_credential_signature(&made.public, &DIGEST, &signature),
            Ok(true)
        );
    }
}

#[test]
fn two_users_site_keys_give_two_values() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let anna = tpm.enrol(&auth(1)).unwrap();
    let ben = tpm.enrol(&auth(2)).unwrap();
    let annas = tpm
        .make_credential(&anna, None, &auth(1), None, &rp(1))
        .unwrap()
        .unwrap();
    let bens = tpm
        .make_credential(&ben, None, &auth(2), None, &rp(1))
        .unwrap()
        .unwrap();
    // Anna's passkey key does not load under Ben's root key, and Ben's site key does not give the
    // value of Anna's key.
    assert!(tpm
        .sign_with_credential(
            &ben,
            None,
            &auth(2),
            &bens.site_key,
            &annas.key,
            &rp(1),
            &DIGEST
        )
        .is_err());
    assert!(tpm
        .sign_with_credential(
            &anna,
            None,
            &auth(1),
            &bens.site_key,
            &annas.key,
            &rp(1),
            &DIGEST
        )
        .is_err());
}

#[test]
fn a_passkey_key_survives_a_pin_change() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let old = tpm.enrol(&auth(1)).unwrap();
    let made = tpm
        .make_credential(&old, None, &auth(1), None, &rp(1))
        .unwrap()
        .unwrap();
    let new = tpm.change_auth(&old, &auth(1), &auth(2)).unwrap();
    let signature = tpm
        .sign_with_credential(
            &new,
            None,
            &auth(2),
            &made.site_key,
            &made.key,
            &rp(1),
            &DIGEST,
        )
        .unwrap()
        .expect("the new PIN signs");
    assert_eq!(
        tpm.verify_credential_signature(&made.public, &DIGEST, &signature),
        Ok(true)
    );
    assert_eq!(
        tpm.sign_with_credential(
            &new,
            None,
            &auth(1),
            &made.site_key,
            &made.key,
            &rp(1),
            &DIGEST
        ),
        Ok(None),
        "the old PIN does not open the new blob"
    );
}

#[test]
fn a_passkey_key_opens_under_a_root_key_with_the_match_branch() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let agent = tpm.make_agent_key(&auth(9)).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&auth(7), &agent, &auth(9)).unwrap();
    let made = tpm
        .make_credential(&root, Some(&unlock), &auth(7), None, &rp(1))
        .unwrap()
        .unwrap();
    let signature = tpm
        .sign_with_credential(
            &root,
            Some(&unlock),
            &auth(7),
            &made.site_key,
            &made.key,
            &rp(1),
            &DIGEST,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        tpm.verify_credential_signature(&made.public, &DIGEST, &signature),
        Ok(true)
    );
}
