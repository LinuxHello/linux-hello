//! Tests of the check that a key blob is one this provider made. They need no TPM: the check
//! looks only at the public area.

use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::structures::{
    Digest, Public, PublicBuilder, PublicKeyRsa, PublicRsaParametersBuilder,
};
use tss_esapi::structures::{RsaExponent, SymmetricDefinitionObject};

use super::*;
use crate::testing::SoftTpm;

/// A public area like the one `enrol` makes, with the attributes `attributes` builds on top of the
/// standard ones, and an `auth_policy` when asked.
fn public_with(no_da: bool, policy: Option<Vec<u8>>) -> Public {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_decrypt(true)
        .with_sign_encrypt(false)
        .with_restricted(true)
        .with_no_da(no_da)
        .build()
        .unwrap();
    let mut builder = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Rsa)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_rsa_parameters(
            PublicRsaParametersBuilder::new_restricted_decryption_key(
                SymmetricDefinitionObject::AES_128_CFB,
                RsaKeyBits::Rsa2048,
                RsaExponent::default(),
            )
            .build()
            .unwrap(),
        )
        .with_rsa_unique_identifier(PublicKeyRsa::default());
    if let Some(policy) = policy {
        builder = builder.with_auth_policy(Digest::try_from(policy).unwrap());
    }
    builder.build().unwrap()
}

#[test]
fn the_key_that_enrol_makes_is_accepted() {
    assert_eq!(check_template(&public_with(false, None), None), Ok(()));
}

#[test]
fn a_key_with_no_da_is_refused() {
    // R-19, #361: such a key never locks, however many wrong PINs are tried.
    assert!(check_template(&public_with(true, None), None).is_err());
}

#[test]
fn a_key_with_an_auth_policy_is_refused() {
    assert!(check_template(&public_with(false, Some(vec![7; 32])), None).is_err());
}

#[test]
fn a_root_key_with_a_policy_of_another_shape_is_refused() {
    // ADR-0029, decision 1: the only policy a root key may have is the match branch its record
    // names; any other could be a way into the key that needs no PIN.
    let with_policy = public_with(false, Some(vec![7; 32]));
    assert!(check_template(&with_policy, Some(&[8; 32])).is_err());
    assert_eq!(check_template(&with_policy, Some(&[7; 32])), Ok(()));
    assert_eq!(
        check_template(&public_with(false, None), Some(&[7; 32])),
        Ok(())
    );
}

#[test]
fn a_key_of_another_type_is_refused() {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .build()
        .unwrap();
    let other = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(tss_esapi::structures::PublicKeyedHashParameters::new(
            tss_esapi::structures::KeyedHashScheme::HMAC_SHA_256,
        ))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .unwrap();
    assert!(check_template(&other, None).is_err());
}

#[test]
fn a_pin_is_proved_with_a_keyed_hash_child_and_no_rsa_key_is_made() {
    // #376: an RSA key costs a prime search, seconds on a hardware TPM; a keyed-hash key costs
    // none and needs the parent's authorisation all the same.
    let proof = proof_template().unwrap();
    assert!(matches!(proof, Public::KeyedHash { .. }));
    let attributes = proof.object_attributes();
    assert!(attributes.fixed_tpm() && attributes.fixed_parent() && attributes.user_with_auth());
    assert!(!attributes.no_da());
}

/// A keyed-hash public area like the history key, with `sensitive_data_origin` and `fixed_tpm` as
/// given.
fn keyed_hash_with(sensitive_data_origin: bool, fixed_tpm: bool) -> Public {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(fixed_tpm)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(sensitive_data_origin)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .build()
        .unwrap();
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(tss_esapi::structures::PublicKeyedHashParameters::new(
            tss_esapi::structures::KeyedHashScheme::HMAC_SHA_256,
        ))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .unwrap()
}

#[test]
fn a_history_key_of_another_template_is_refused() {
    // ADR-0021, amendment of 2026-12-04: the history key is made by the TPM, in this TPM. A key
    // whose secret its maker chose, or one brought from elsewhere, is refused before it is loaded.
    assert_eq!(check_history_template(&keyed_hash_with(true, true)), Ok(()));
    assert_eq!(check_history_template(&proof_template().unwrap()), Ok(()));
    assert!(check_history_template(&keyed_hash_with(false, true)).is_err());
    assert!(check_history_template(&keyed_hash_with(true, false)).is_err());
    assert!(check_history_template(&public_with(false, None)).is_err());
}

/// A public area like the one `make_agent_key` makes, with `change` applied to its attributes and
/// an `auth_policy` when asked.
fn agent_key_with(
    change: impl FnOnce(ObjectAttributesBuilder) -> ObjectAttributesBuilder,
    policy: Option<Vec<u8>>,
) -> Public {
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::structures::{
        EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme, PublicEccParametersBuilder,
        SymmetricDefinitionObject as Symmetric,
    };
    let attributes = change(
        ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_sign_encrypt(true)
            .with_no_da(true),
    )
    .build()
    .unwrap();
    let mut builder = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new()
                .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
                .with_curve(EccCurve::NistP256)
                .with_is_signing_key(true)
                .with_is_decryption_key(false)
                .with_restricted(false)
                .with_symmetric(Symmetric::Null)
                .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
                .build()
                .unwrap(),
        )
        .with_ecc_unique_identifier(EccPoint::default());
    if let Some(policy) = policy {
        builder = builder.with_auth_policy(Digest::try_from(policy).unwrap());
    }
    builder.build().unwrap()
}

#[test]
fn the_agent_key_template_is_accepted() {
    // ADR-0029, decision 4: the key the provider makes for the Agent passes its own check, and a
    // public area built here the same way is the same key.
    assert_eq!(
        check_agent_key_template(&agent_key_template().unwrap()),
        Ok(())
    );
    assert_eq!(
        check_agent_key_template(&agent_key_with(|a| a, None)),
        Ok(())
    );
}

#[test]
fn an_agent_key_without_no_da_is_refused() {
    // A fault in the Agent must never lock the TPM for everyone.
    assert!(check_agent_key_template(&agent_key_with(|a| a.with_no_da(false), None)).is_err());
}

#[test]
fn an_agent_key_with_a_policy_is_refused() {
    assert!(check_agent_key_template(&agent_key_with(|a| a, Some(vec![7; 32]))).is_err());
}

#[test]
fn an_agent_key_the_tpm_did_not_make_is_refused() {
    // A key whose secret its maker chose, or one brought from another TPM, could sign without this
    // TPM and approve a use of the match branch from anywhere.
    assert!(check_agent_key_template(&agent_key_with(
        |a| a.with_sensitive_data_origin(false),
        None
    ))
    .is_err());
    assert!(check_agent_key_template(&agent_key_with(|a| a.with_fixed_tpm(false), None)).is_err());
}

#[test]
fn a_restricted_agent_key_is_refused() {
    // A restricted key signs only digests the TPM made itself, so it could never sign the nonce of
    // PolicySigned; accepting one would hide that until the first use.
    assert!(check_agent_key_template(&agent_key_with(|a| a.with_restricted(true), None)).is_err());
}

#[test]
fn a_root_key_is_not_an_agent_key() {
    assert!(check_agent_key_template(&public_with(false, None)).is_err());
}

/// The TPM forgets what it saved when it is reset. Here the saved primary is another TPM's, which
/// this one refuses in the same way.
#[test]
fn a_primary_the_tpm_has_forgotten_is_made_again() {
    let Some(soft) = SoftTpm::start() else { return };
    let Some(other) = SoftTpm::start() else {
        return;
    };
    let mut tpm = soft.open();
    let root = tpm.enrol(&[7; AUTH_BYTES]).unwrap();
    tpm.saved_primary = other.open().saved_primary;
    assert!(
        tpm.context.context_load(tpm.saved_primary.clone()).is_err(),
        "the control: this TPM does not take it"
    );
    assert_eq!(tpm.verify(&root, &[7; AUTH_BYTES]), Ok(true));
    assert_eq!(tpm.verify(&root, &[8; AUTH_BYTES]), Ok(false));
    let saved = tpm.context.context_load(tpm.saved_primary.clone());
    assert!(saved.is_ok(), "the new one is saved for the next time");
}
