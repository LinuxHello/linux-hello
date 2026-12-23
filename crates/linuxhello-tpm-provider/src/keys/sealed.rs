//! The password of the person's passkey file, sealed in the TPM (ADR-0035, amendment of
//! 2026-12-22; spike 0658).
//!
//! In plain words: portable passkeys live in a KeePassXC file with a password of its own. Linux
//! Hello keeps a copy of that password that only this TPM can open. The copy is a *sealed object*:
//! a small secret the TPM wraps as a child of the user's root key R, so it opens only when R does.
//! That gives it the rules of every other key: the PIN opens it, and a fingerprint or face match
//! does so only while the unlock window is open (ADR-0029). A PIN change keeps it, because R stays
//! the same key; a reset loses it, because R is gone.
//!
//! The sealed object has no password of its own: loading it already needs R's authorisation. It is
//! exempt from the TPM's lockout (`noDA`), as the passkey keys are, so using it counts nothing; R
//! is not exempt, so a wrong PIN still counts.
//!
//! C4 component: `tpmKeys` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::structures::{
    Digest, KeyedHashScheme, Private, Public, PublicBuilder, PublicKeyedHashParameters,
    SensitiveData,
};
use tss_esapi::traits::UnMarshall;

use zeroize::Zeroizing;

use crate::wire::Password;

use super::credential::{settle, RootAuth};
use super::{blobs_of, failed, Blobs, Step, Tpm, TpmError, Unlock, AUTH_BYTES};

impl Tpm {
    /// Seals `password` under the root key in `root`, opened with `pin`, and returns the sealed
    /// copy's blobs. `unlock` is the root key's unlock index when it may have the match branch as
    /// its policy, so that it loads.
    ///
    /// `Ok(None)` for a wrong PIN, which counts in the TPM's lockout. The password crosses the TPM
    /// interface only in a session salted to the root key, encrypted
    /// (`the_password_never_crosses_the_tpm_interface_in_clear`).
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] in lockout; [`TpmError::Failed`] for a root key this provider did not
    /// make, or any other refusal.
    pub fn seal_password(
        &mut self,
        root: &Blobs,
        unlock: Option<&Unlock>,
        pin: &[u8; AUTH_BYTES],
        password: &Password,
    ) -> Result<Option<Blobs>, TpmError> {
        let secret = SensitiveData::try_from(password.as_bytes()).map_err(failed)?;
        let r = self.load_root(root, unlock)?;
        let outcome = self.set_pin(r, pin).and_then(|()| {
            let created = self.with_root(r, &RootAuth::Pin, |c| {
                c.create(r, sealed_template()?, None, Some(secret), None, None)
            })?;
            Ok(blobs_of(&created.out_public, &created.out_private)?)
        });
        let _ = self.context.flush_context(r.into());
        settle(outcome)
    }

    /// The password sealed in `sealed`, under the root key in `root` opened with `pin`.
    ///
    /// `Ok(None)` for a wrong PIN, which counts in the TPM's lockout
    /// (`the_passkey_database_password_opens_only_with_the_pin_or_in_the_window`).
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] in lockout; [`TpmError::Failed`] for a sealed copy or root key this
    /// provider did not make, a copy sealed under another root key, or any other refusal.
    pub fn unseal_password(
        &mut self,
        root: &Blobs,
        unlock: Option<&Unlock>,
        pin: &[u8; AUTH_BYTES],
        sealed: &Blobs,
    ) -> Result<Option<Password>, TpmError> {
        let parts = sealed_parts(sealed)?;
        let r = self.load_root(root, unlock)?;
        let outcome = self
            .set_pin(r, pin)
            .and_then(|()| self.unseal_under(r, &RootAuth::Pin, parts));
        let _ = self.context.flush_context(r.into());
        settle(outcome)
    }

    /// [`Tpm::unseal_password`] with the root key opened through its match branch instead of the
    /// PIN (ADR-0029): `unlock` is its unlock index, `agent` the Agent's key A and `agent_auth` its
    /// password.
    ///
    /// `Ok(None)` when the window is closed, and then nothing is sent to open the root key (P-06).
    /// Nothing here counts in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// As [`Tpm::make_credential_by_match`], and [`TpmError::Failed`] for a sealed copy this
    /// provider did not make or one sealed under another root key.
    pub fn unseal_password_by_match(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
        sealed: &Blobs,
    ) -> Result<Option<Password>, TpmError> {
        let parts = sealed_parts(sealed)?;
        self.by_match(root, unlock, agent, agent_auth, |tpm, r, how| {
            tpm.unseal_under(r, how, parts)
        })
    }

    /// Loads the sealed object of `parts` under the root key at `r`, authorised as `how` says, and
    /// reads the password out of it. The answer comes back encrypted in a session salted to the
    /// root key.
    fn unseal_under(
        &mut self,
        r: KeyHandle,
        how: &RootAuth<'_>,
        (public, private): (Public, Private),
    ) -> Result<Password, Step> {
        let object = self.with_root(r, how, |c| c.load(r, private, public))?;
        let read = self.salted_session(r, false, true).and_then(|session| {
            let read = self
                .context
                .execute_with_session(Some(session), |c| c.unseal(object.into()));
            self.end(session);
            // The PIN was proved when the object was loaded, so a refusal here is never a wrong PIN.
            read.map_err(super::classify)
        });
        let _ = self.context.flush_context(object.into());
        Password::new(Zeroizing::new(read?.value().to_vec()))
            .ok_or_else(|| Step::Tpm(failed("a sealed password of another length")))
    }
}

/// The template of the sealed password: a keyed-hash object without a scheme, which is how a TPM
/// holds data it only gives back. Bound to this TPM and to the root key (`fixedTPM`,
/// `fixedParent`), read with its empty password once loaded (`userWithAuth`), exempt from the
/// lockout (`noDA`), without a policy. Not `sensitiveDataOrigin`: the secret is the person's, not
/// the TPM's.
fn sealed_template() -> Result<Public, tss_esapi::Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
}

/// The public and private parts of a sealed copy's blobs. A public part that is not one
/// [`sealed_template`] makes is refused before the TPM is asked, so another key of the user cannot
/// be passed for the password (`a_key_that_is_not_a_sealed_password_is_refused`). Only the `unique`
/// field is left out: the TPM fills it in.
fn sealed_parts(blobs: &Blobs) -> Result<(Public, Private), TpmError> {
    let public = Public::unmarshall(&blobs.public).map_err(failed)?;
    let want = sealed_template().map_err(failed)?;
    match (&public, &want) {
        (
            Public::KeyedHash {
                object_attributes,
                name_hashing_algorithm,
                auth_policy,
                parameters,
                ..
            },
            Public::KeyedHash {
                object_attributes: want_attributes,
                name_hashing_algorithm: want_name,
                auth_policy: want_policy,
                parameters: want_parameters,
                ..
            },
        ) if object_attributes == want_attributes
            && name_hashing_algorithm == want_name
            && auth_policy == want_policy
            && parameters == want_parameters => {}
        _ => {
            return Err(TpmError::Failed(
                "the sealed password is not one this provider made".to_string(),
            ))
        }
    }
    let private = Private::try_from(blobs.private.clone()).map_err(failed)?;
    Ok((public, private))
}
