//! Tests, and placeholder tests, for the security properties that the TPM credential provider (C4 container `tpmProvider`) owns.
//!
//! Each test is named after its property in `docs/security/properties.md`. A test that cannot be
//! written yet is `#[ignore]`d with the reason. A placeholder is not a passing
//! test: it panics if it is run. Remove the `#[ignore]`, write the test and watch it fail
//! before writing the code it tests.

use linuxhello_tpm_provider::wire::AUTH_BYTES;

/// P-03: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the provider interface behind the virtual CTAP authenticator is not built yet (ADR-0005)"]
fn credential_for_another_relying_party_is_never_returned() {
    unimplemented!("P-03: write this test when it is unblocked");
}

/// P-06: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the TPM policy of ADR-0029 is not built yet"]
fn biometric_match_outside_a_tpm_bounded_window_does_not_load_a_key() {
    unimplemented!("P-06: write this test when it is unblocked");
}

/// P-08: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, not blocked: the key service exists (`src/keys.rs`); no test of this property is written yet"]
fn tpm_keys_are_created_non_exportable() {
    unimplemented!("P-08: write this test");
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

/// P-16: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: no child key exists yet; device-bound passkeys wait for the virtual CTAP authenticator (ADR-0005)"]
fn pin_change_keeps_child_keys_loadable() {
    unimplemented!("P-16: write this test when it is unblocked");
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

/// P-18: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, not blocked: the provider's key service and the Agent's reset exist; the test needs a software TPM and is not written yet"]
fn reset_destroys_root_key_and_every_child_key() {
    unimplemented!("P-18: write this test");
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
