//! Placeholder tests for the security properties that the KeePassXC provider bridge (C4 container `kpxcBridge`) owns.
//!
//! Each test is named after its property in `docs/security/properties.md` and is
//! `#[ignore]`d with the reason it cannot be written yet. A placeholder is not a passing
//! test: it panics if it is run. Remove the `#[ignore]`, write the test and watch it fail
//! before writing the code it tests.

/// P-03: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the provider interface behind the virtual CTAP authenticator is not built yet (ADR-0005)"]
fn kpxc_credential_for_another_relying_party_is_never_returned() {
    unimplemented!("P-03: write this test when it is unblocked");
}

/// P-10: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the bridge's passkey database does not exist yet (ADR-0035)"]
fn kpxc_bridge_never_gives_out_private_key_material() {
    unimplemented!("P-10: write this test when it is unblocked");
}

/// P-23: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the bridge's passkey database does not exist yet (ADR-0035)"]
fn malformed_passkey_database_is_refused() {
    unimplemented!("P-23: write this test when it is unblocked");
}

/// P-24: see `docs/security/properties.md`.
#[test]
#[ignore = "placeholder, blocked: the bridge's start-up code does not exist yet"]
fn kpxc_bridge_refuses_to_start_without_enforced_apparmor_profile() {
    unimplemented!("P-24: write this test when it is unblocked");
}
