//! Tests, and placeholder tests, for the security properties that the TPM credential provider (C4 container `tpmProvider`) owns.
//!
//! Each test is named after its property in `docs/security/properties.md`. A test that cannot be
//! written yet is `#[ignore]`d with the reason. A placeholder is not a passing
//! test: it panics if it is run. Remove the `#[ignore]`, write the test and watch it fail
//! before writing the code it tests.

use linuxhello_tpm_provider::keys::{Credential, Tpm, Unlock};
use linuxhello_tpm_provider::testing::SoftTpm;
use linuxhello_tpm_provider::wire::{Blobs, AUTH_BYTES};
use tss_esapi::structures::Public;
use tss_esapi::traits::UnMarshall;

/// The stretched PIN of the user in these tests.
const PIN: [u8; AUTH_BYTES] = [7; AUTH_BYTES];
/// The password of the Agent's own key.
const AGENT: [u8; AUTH_BYTES] = [9; AUTH_BYTES];
/// The hash of the relying party id the passkeys are made for.
const RP: [u8; 32] = [1; 32];
/// The digest to sign.
const DIGEST: [u8; 32] = [0x5a; 32];

/// Whether `made` signs under `root` with `pin`, and the signature is by its own key.
fn signs(
    tpm: &mut Tpm,
    root: &Blobs,
    unlock: Option<&Unlock>,
    pin: &[u8; AUTH_BYTES],
    made: &Credential,
) -> bool {
    let signature = tpm
        .sign_with_credential(root, unlock, pin, &made.site_key, &made.key, &RP, &DIGEST)
        .expect("the TPM answers")
        .expect("the PIN is right");
    tpm.verify_credential_signature(&made.public, &DIGEST, &signature)
        .expect("the TPM checks the signature")
}

/// P-03: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the provider interface behind the virtual CTAP authenticator is not built yet (ADR-0005)"]
fn credential_for_another_relying_party_is_never_returned() {
    unimplemented!("P-03: write this test when it is unblocked");
}

/// P-08: every key the provider makes and hands to the Agent is bound to this TPM (`fixedTPM`) and
/// to its parent key (`fixedParent`), so the TPM refuses to export it. The public part is what the
/// TPM signed for when it wrapped the private part, so a changed one would not load.
#[test]
fn tpm_keys_are_created_non_exportable() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let plain_root = tpm.enrol(&PIN).unwrap();
    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    let passkey = tpm
        .make_credential(&root, Some(&unlock), &PIN, None, &RP)
        .unwrap()
        .expect("the right PIN makes a passkey");
    for (name, key) in [
        ("root key", &plain_root),
        ("root key with the match branch", &root),
        ("Agent's key", &agent),
        ("PIN-proof key", &unlock.key),
        ("site key", &passkey.site_key),
        ("passkey key", &passkey.key),
    ] {
        let attributes = Public::unmarshall(&key.public).unwrap().object_attributes();
        assert!(attributes.fixed_tpm(), "{name}: fixedTPM");
        assert!(attributes.fixed_parent(), "{name}: fixedParent");
    }
}

/// P-09: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, not blocked: the key service exists (`src/keys.rs`); no test of this property is written yet"]
fn no_interface_returns_private_key_material() {
    unimplemented!("P-09: write this test");
}

/// P-11: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the provider interface behind the virtual CTAP authenticator is not built yet (ADR-0005)"]
fn signature_without_user_presence_is_refused() {
    unimplemented!("P-11: write this test when it is unblocked");
}

/// P-16: a passkey made before a PIN change still signs after it, with the new PIN, both under a
/// root key that only the PIN opens and under one with the match branch.
#[test]
fn pin_change_keeps_child_keys_loadable() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let new_pin = [8; AUTH_BYTES];

    let root = tpm.enrol(&PIN).unwrap();
    let made = tpm
        .make_credential(&root, None, &PIN, None, &RP)
        .unwrap()
        .unwrap();
    let changed = tpm.change_auth(&root, &PIN, &new_pin).unwrap();
    assert!(signs(&mut tpm, &changed, None, &new_pin, &made));

    let agent = tpm.make_agent_key(&AGENT).unwrap();
    let (root, unlock) = tpm.enrol_with_unlock(&PIN, &agent, &AGENT).unwrap();
    let made = tpm
        .make_credential(&root, Some(&unlock), &PIN, None, &RP)
        .unwrap()
        .unwrap();
    let (changed, unlock) = tpm.change_pin(&root, &unlock, &PIN, &new_pin).unwrap();
    assert!(signs(&mut tpm, &changed, Some(&unlock), &new_pin, &made));
}

/// P-16: after a PIN change the changed record opens with the new PIN and not with the old one,
/// while a copy of the record made before the change still opens with the old PIN (the old key blob
/// stays valid in the TPM; spike #142). On a software TPM; skipped without `swtpm`.
#[test]
fn old_pin_is_refused_after_a_change() {
    let Some(soft) = linuxhello_tpm_provider::testing::SoftTpm::start() else {
        return;
    };
    let mut tpm = soft.open();
    let (old, new) = ([1_u8; AUTH_BYTES], [2_u8; AUTH_BYTES]);
    let before = tpm.enrol(&old).expect("enrol");
    let after = tpm.change_auth(&before, &old, &new).expect("change");
    assert_eq!(
        tpm.verify(&after, &new).ok(),
        Some(true),
        "the new PIN opens"
    );
    assert_eq!(
        tpm.verify(&after, &old).ok(),
        Some(false),
        "the old PIN does not"
    );
    assert_eq!(
        tpm.verify(&before, &old).ok(),
        Some(true),
        "a copy made before the change still opens with the old PIN"
    );
}

/// P-18, the TPM's half: a reset deletes the wrapped root key, and the TPM keeps no copy. The next
/// enrolment makes another root key, even with the same PIN, and no passkey made under the old one
/// signs again. That the Agent deletes the record is P-44. A copy of the record made before the
/// reset is not destroyed: the last assertion shows that it still opens.
#[test]
fn reset_destroys_root_key_and_every_child_key() {
    let Some(soft) = SoftTpm::start() else { return };
    let mut tpm = soft.open();
    let old = tpm.enrol(&PIN).unwrap();
    let passkey = tpm
        .make_credential(&old, None, &PIN, None, &RP)
        .unwrap()
        .unwrap();
    assert!(signs(&mut tpm, &old, None, &PIN, &passkey));

    // The reset: the Agent deletes `old`. The user then sets the same PIN again.
    let new = tpm.enrol(&PIN).unwrap();
    assert_ne!(new.public, old.public, "the PIN does not give the key back");
    let refused = tpm.sign_with_credential(
        &new,
        None,
        &PIN,
        &passkey.site_key,
        &passkey.key,
        &RP,
        &DIGEST,
    );
    assert!(refused.is_err(), "{refused:?}");
    // The old site key does not carry over into a new passkey either.
    let made = tpm.make_credential(&new, None, &PIN, Some(&passkey.site_key), &RP);
    assert!(made.is_err(), "a site key of the old root key loaded");

    assert!(
        signs(&mut tpm, &old, None, &PIN, &passkey),
        "a copy of the record made before the reset still opens"
    );
}

/// P-22: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the provider interface behind the virtual CTAP authenticator is not built yet (ADR-0005)"]
fn malformed_ctap_request_is_refused() {
    unimplemented!("P-22: write this test when it is unblocked");
}

/// P-24: the provider, started here without its AppArmor profile, refuses to start, says why, and
/// does so before it opens the TPM or binds its socket.
#[test]
fn tpm_provider_refuses_to_start_without_enforced_apparmor_profile() {
    let started = std::time::Instant::now();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_linuxhello-tpm-provider"))
        .env_clear()
        .output()
        .expect("run the provider");
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("refusing to start") && said.contains("AppArmor"),
        "{said}"
    );
    assert!(!said.contains("TPM is not available"), "{said}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
