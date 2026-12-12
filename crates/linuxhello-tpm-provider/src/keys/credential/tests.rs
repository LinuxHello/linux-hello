//! Tests of the checks that a passkey key's blob and a site key's blob are ones this provider
//! made. They need no TPM: the checks look only at the public area.

use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::structures::{
    Digest, EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme, KeyedHashScheme, Public,
    PublicBuilder, PublicEccParametersBuilder, PublicKeyedHashParameters,
    SymmetricDefinitionObject,
};

use super::*;

/// A P-256 signing key with the attributes of a passkey key, except `no_da` and
/// `sensitive_data_origin` as given, and an `auth_policy` when asked.
fn ecc_key(no_da: bool, sensitive_data_origin: bool, policy: Option<Vec<u8>>) -> Public {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(sensitive_data_origin)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_no_da(no_da)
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
                .with_symmetric(SymmetricDefinitionObject::Null)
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
fn the_passkey_key_template_is_accepted() {
    assert_eq!(
        check_credential_template(&credential_template().unwrap()),
        Ok(())
    );
    assert_eq!(
        check_credential_template(&ecc_key(true, true, None)),
        Ok(())
    );
}

#[test]
fn a_passkey_key_without_no_da_is_refused() {
    // ADR-0029, decision 5: a refusal for another relying party must not count in the lockout.
    assert!(check_credential_template(&ecc_key(false, true, None)).is_err());
}

#[test]
fn a_passkey_key_the_tpm_did_not_make_is_refused() {
    // Without sensitiveDataOrigin the private key was chosen by whoever made the blob.
    assert!(check_credential_template(&ecc_key(true, false, None)).is_err());
}

#[test]
fn a_passkey_key_with_a_policy_is_refused() {
    // A policy could be a way to use the key without its relying party's value.
    assert!(check_credential_template(&ecc_key(true, true, Some(vec![7; 32]))).is_err());
}

#[test]
fn a_site_key_of_another_template_is_refused() {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(false)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .build()
        .unwrap();
    let imported = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
            KeyedHashScheme::HMAC_SHA_256,
        ))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .unwrap();
    assert!(check_site_key_template(&imported).is_err());
    assert!(check_site_key_template(&ecc_key(true, true, None)).is_err());
    assert_eq!(check_site_key_template(&proof_template().unwrap()), Ok(()));
}
