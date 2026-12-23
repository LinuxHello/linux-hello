//! Passkey keys: a key in the TPM for each passkey, which signs for its own relying party and for
//! no other (spike 0119, P-03).
//!
//! In plain words: a passkey key is a child of the user's root key R, so it opens only when R does.
//! Its password is not stored anywhere: the TPM works it out each time, as a keyed hash of the
//! relying party's id hash made with the user's *site key* H, a keyed-hash key that is also a child
//! of R. A request for another relying party gives another password, and the TPM refuses it. The
//! passkey key is exempt from the TPM's lockout (`noDA`, ADR-0029 decision 5), so such a refusal
//! counts nothing; R is not exempt, so a wrong PIN still counts.
//!
//! H is made once per user, with the same template as the history key but as a separate key: one
//! purpose for each key. The Agent keeps its blobs beside the root key and passes them back.
//!
//! R is opened with the PIN, or through a fingerprint or face match (ADR-0029, #582): R's match
//! branch holds only while the unlock index U holds 1, from the PIN until the next lock, logout or
//! reboot, and each use of R needs a fresh signature by the Agent's key A over the TPM nonce of its
//! own policy session (P-06). Both ways share every step after R is opened.
//!
//! C4 component: `tpmKeys` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, NvIndexHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::HashScheme;
use tss_esapi::structures::{
    Auth, Digest, HashcheckTicket, MaxBuffer, Private, Public, Signature, SignatureScheme,
};
use tss_esapi::traits::UnMarshall;
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
use tss_esapi::Context;

use zeroize::Zeroizing;

use super::{
    agent_key_template, auth_of, blobs_of, check_agent_key_template, check_proof_key_template,
    classify, failed, is_wrong_auth, proof_template, Blobs, Step, Tpm, TpmError, Unlock,
    AUTH_BYTES,
};

/// The root key R while one operation uses it.
pub(super) struct OpenRoot<'a> {
    /// R, loaded.
    pub(super) key: KeyHandle,
    /// The salted session of the operation, which encrypts the parameters of its commands
    /// ([`Tpm::encrypted_session`]). Its salt went to R, whose public half the record names.
    pub(super) session: AuthSession,
    /// What opens R.
    how: RootAuth<'a>,
}

/// How each command that uses the root key R is authorised.
enum RootAuth<'a> {
    /// With R's password, the PIN, already set on R's handle.
    Pin,
    /// Through R's match branch (ADR-0029, decision 1): U open at `index`, and A's two halves and
    /// password, to sign each session's nonce.
    Match {
        /// The unlock index U.
        index: NvIndexHandle,
        /// The Agent's key A, not loaded.
        agent: (Public, Private),
        /// A's password.
        agent_auth: &'a [u8; AUTH_BYTES],
    },
}

/// A passkey key that was made, and the site key it was made with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    /// The user's site key H: the one the caller passed, or the one made now. Kept by the Agent
    /// beside the root key.
    pub site_key: Blobs,
    /// The passkey key.
    pub key: Blobs,
    /// The passkey key's public point, uncompressed: `0x04`, then x and y, 32 bytes each.
    pub public: [u8; 65],
}

impl Tpm {
    /// Makes a passkey key for the relying party whose id hash is `rp_id_hash`, under the root key
    /// in `root`, opened with `pin`. `unlock` is the root key's unlock index when it may have the
    /// match branch as its policy (ADR-0029), so that it loads; the PIN opens it either way.
    /// Without `site_key` the user's site key is made now and returned with the passkey key.
    ///
    /// `Ok(None)` for a wrong PIN, which counts in the TPM's lockout like any wrong PIN
    /// (`a_wrong_pin_makes_no_passkey_and_signs_nothing`). Every command that carries the PIN or
    /// the new key's password runs in a session salted to the root key, with its parameters
    /// encrypted.
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] in lockout; [`TpmError::Failed`] for a site key or root key this
    /// provider did not make, or any other refusal.
    pub fn make_credential(
        &mut self,
        root: &Blobs,
        unlock: Option<&Unlock>,
        pin: &[u8; AUTH_BYTES],
        site_key: Option<&Blobs>,
        rp_id_hash: &[u8; 32],
    ) -> Result<Option<Credential>, TpmError> {
        let kept = site_key.map(site_key_parts).transpose()?;
        self.by_pin(root, unlock, pin, |tpm, root| {
            tpm.make_credential_under(root, kept, rp_id_hash)
        })
    }

    /// [`Tpm::make_credential`] with R opened through its match branch instead of the PIN
    /// (ADR-0029; #582): `unlock` is R's unlock index, `agent` the Agent's key A and `agent_auth`
    /// its password.
    ///
    /// `Ok(None)` when the window is closed, that is when U does not hold 1, and then nothing is
    /// sent to open R (P-06, `biometric_match_outside_a_tpm_bounded_window_does_not_load_a_key`).
    /// Each command that uses R gets its own policy session, `PolicyNV(U == 1)` and
    /// `PolicySigned` by A over that session's TPM nonce, so one approval opens R for one command
    /// and cannot be replayed (ADR-0029, decision 4). Nothing here counts in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when `unlock` records no match branch
    /// (`a_root_key_without_the_match_branch_signs_nothing_by_match`), when `agent` is not a key of
    /// the Agent's template or not the key R's branch names
    /// (`another_keys_signature_does_not_sign_with_a_passkey_key`), for a site key or root key
    /// this provider did not make, or for any other refusal.
    pub fn make_credential_by_match(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
        site_key: Option<&Blobs>,
        rp_id_hash: &[u8; 32],
    ) -> Result<Option<Credential>, TpmError> {
        let kept = site_key.map(site_key_parts).transpose()?;
        self.by_match(root, unlock, agent, agent_auth, |tpm, root| {
            tpm.make_credential_under(root, kept, rp_id_hash)
        })
    }

    /// Signs `digest` with the passkey key `key` for the relying party whose id hash is
    /// `rp_id_hash`, under the root key in `root` opened with `pin`. Answers `r || s`, each
    /// left-padded to 32 bytes; DER is the caller's job.
    ///
    /// `Ok(None)` for a wrong PIN, which counts in the TPM's lockout. A key made for another
    /// relying party is refused by the TPM, which is an `Err` and counts nothing
    /// (`credential_for_another_relying_party_is_never_returned`,
    /// `a_refusal_for_another_relying_party_does_not_count_in_the_lockout`).
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] in lockout; [`TpmError::Failed`] for a key of another relying party,
    /// a key, site key or root key this provider did not make, or any other refusal.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_credential(
        &mut self,
        root: &Blobs,
        unlock: Option<&Unlock>,
        pin: &[u8; AUTH_BYTES],
        site_key: &Blobs,
        key: &Blobs,
        rp_id_hash: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 64]>, TpmError> {
        let site = site_key_parts(site_key)?;
        let credential = credential_parts(key)?;
        self.by_pin(root, unlock, pin, |tpm, root| {
            tpm.sign_under(root, site, credential, rp_id_hash, digest)
        })
    }

    /// [`Tpm::sign_with_credential`] with R opened through its match branch instead of the PIN,
    /// as [`Tpm::make_credential_by_match`] does (ADR-0029; #582).
    ///
    /// `Ok(None)` when the window is closed, and then nothing is sent to open R (P-06). A key made
    /// for another relying party is refused by the TPM, which is an `Err` and counts nothing
    /// (`a_match_signs_nothing_for_another_relying_party`).
    ///
    /// # Errors
    ///
    /// As [`Tpm::make_credential_by_match`], and [`TpmError::Failed`] for a key of another relying
    /// party or a key this provider did not make.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_credential_by_match(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
        site_key: &Blobs,
        key: &Blobs,
        rp_id_hash: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 64]>, TpmError> {
        let site = site_key_parts(site_key)?;
        let credential = credential_parts(key)?;
        self.by_match(root, unlock, agent, agent_auth, |tpm, root| {
            tpm.sign_under(root, site, credential, rp_id_hash, digest)
        })
    }

    /// Whether `signature` (`r || s`) is a signature over `digest` by the passkey key whose public
    /// point is `public`, checked by the TPM. For tests, which then need no ECDSA code of their own.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when the point is not on the curve or the TPM refuses otherwise.
    #[cfg(feature = "testing")]
    pub fn verify_credential_signature(
        &mut self,
        public: &[u8; 65],
        digest: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<bool, TpmError> {
        use tss_esapi::attributes::ObjectAttributesBuilder;
        use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
        use tss_esapi::interface_types::algorithm::PublicAlgorithm;
        use tss_esapi::interface_types::resource_handles::Hierarchy;
        use tss_esapi::structures::{EccParameter, EccPoint, EccSignature, PublicBuilder};

        let parameter = |bytes: &[u8]| EccParameter::try_from(bytes.to_vec()).map_err(failed);
        let Public::Ecc { parameters, .. } = credential_template().map_err(failed)? else {
            return Err(failed("the passkey key's template is not an ECC key"));
        };
        let attributes = ObjectAttributesBuilder::new()
            .with_user_with_auth(true)
            .with_sign_encrypt(true)
            .build()
            .map_err(failed)?;
        let outside = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(parameters)
            .with_ecc_unique_identifier(EccPoint::new(
                parameter(&public[1..33])?,
                parameter(&public[33..])?,
            ))
            .build()
            .map_err(failed)?;
        let signature = Signature::EcDsa(
            EccSignature::create(
                HashingAlgorithm::Sha256,
                parameter(&signature[..32])?,
                parameter(&signature[32..])?,
            )
            .map_err(failed)?,
        );
        let digest = Digest::try_from(digest.to_vec()).map_err(failed)?;
        let loaded = self
            .context
            .execute_without_session(|c| c.load_external_public(outside, Hierarchy::Null))
            .map_err(failed)?;
        let verified = self
            .context
            .execute_without_session(|c| c.verify_signature(loaded, digest, signature));
        let _ = self.context.flush_context(loaded.into());
        match verified {
            Ok(_) => Ok(true),
            Err(tss_esapi::Error::Tss2Error(rc))
                if rc.kind() == Some(Tss2ResponseCodeKind::Signature) =>
            {
                Ok(false)
            }
            Err(error) => Err(failed(error)),
        }
    }

    /// [`Tpm::make_credential`] once the root key is open.
    fn make_credential_under(
        &mut self,
        root: &OpenRoot<'_>,
        kept: Option<(Public, Private)>,
        rp_id_hash: &[u8; 32],
    ) -> Result<Credential, Step> {
        let (site_key, value) = self.site_value(root, kept, rp_id_hash)?;
        let password = Auth::try_from(value.to_vec())?;
        let created = self.with_root(root, |c| {
            c.create(
                root.key,
                credential_template()?,
                Some(password),
                None,
                None,
                None,
            )
        })?;
        Ok(Credential {
            site_key,
            key: blobs_of(&created.out_public, &created.out_private)?,
            public: point_of(&created.out_public)?,
        })
    }

    /// [`Tpm::sign_with_credential`] once the root key is open.
    fn sign_under(
        &mut self,
        root: &OpenRoot<'_>,
        site: (Public, Private),
        (public, private): (Public, Private),
        rp_id_hash: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<[u8; 64], Step> {
        let (_, value) = self.site_value(root, Some(site), rp_id_hash)?;
        let key = self.with_root(root, |c| c.load(root.key, private, public))?;
        let signed = self.sign_with(root.session, key, &value, digest);
        let _ = self.context.flush_context(key.into());
        signed
    }

    /// Signs `digest` with the passkey key loaded at `key`, whose password is `value`. A refused
    /// password here is not a wrong PIN, which was proved when the key was loaded: it is a key of
    /// another relying party.
    fn sign_with(
        &mut self,
        session: AuthSession,
        key: KeyHandle,
        value: &[u8; 32],
        digest: &[u8; 32],
    ) -> Result<[u8; 64], Step> {
        self.context
            .tr_set_auth(key.into(), Auth::try_from(value.to_vec())?)?;
        let digest = Digest::try_from(digest.to_vec())?;
        let ticket = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: Default::default(),
        })?;
        // Sign answers with a signature, which is not a sized buffer, so its answer cannot be
        // encrypted; the digest still is.
        self.encrypt(session, true, false)?;
        let signed = self.context.execute_with_session(Some(session), |c| {
            c.sign(
                key,
                digest,
                SignatureScheme::EcDsa {
                    hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                },
                ticket,
            )
        });
        let signature = signed.map_err(|error| {
            if is_wrong_auth(&error) {
                Step::Tpm(TpmError::Failed(
                    "the passkey key was refused for this relying party".to_string(),
                ))
            } else {
                Step::from(error)
            }
        })?;
        let Signature::EcDsa(signature) = signature else {
            return Err(Step::Tpm(failed("a signature of another kind")));
        };
        let mut both = [0_u8; 64];
        both[..32].copy_from_slice(&left_padded(signature.signature_r().value())?);
        both[32..].copy_from_slice(&left_padded(signature.signature_s().value())?);
        Ok(both)
    }

    /// The password of a passkey key for `rp_id_hash`: the keyed hash of it made with the site
    /// key, `kept` or made now under the root key. Returns the
    /// site key's blobs with it. Loading or making the site key needs the root key's
    /// authorisation, so a wrong PIN stops here as [`Step::WrongAuth`]. The value comes back
    /// encrypted in a session salted to the root key, and is wiped when dropped.
    fn site_value(
        &mut self,
        root: &OpenRoot<'_>,
        kept: Option<(Public, Private)>,
        rp_id_hash: &[u8; 32],
    ) -> Result<(Blobs, Zeroizing<[u8; 32]>), Step> {
        let (public, private) = match kept {
            Some(pair) => pair,
            None => {
                let created = self.with_root(root, |c| {
                    c.create(root.key, proof_template()?, None, None, None, None)
                })?;
                (created.out_public, created.out_private)
            }
        };
        let blobs = blobs_of(&public, &private)?;
        let site = self.with_root(root, |c| c.load(root.key, private, public))?;
        let mac = self.hmac_with(root.session, site, rp_id_hash);
        let _ = self.context.flush_context(site.into());
        let mac = mac?;
        let mut value = Zeroizing::new([0_u8; 32]);
        if mac.value().len() != value.len() {
            return Err(Step::Tpm(failed("a keyed hash of another length")));
        }
        value.copy_from_slice(mac.value());
        Ok((blobs, value))
    }

    /// Runs `operation` under the root key of `root`, opened with `pin`: `Ok(None)` for a wrong
    /// one. `unlock` is the root key's unlock index when it may have the match branch as its policy.
    pub(super) fn by_pin<T>(
        &mut self,
        root: &Blobs,
        unlock: Option<&Unlock>,
        pin: &[u8; AUTH_BYTES],
        operation: impl FnOnce(&mut Self, &OpenRoot<'_>) -> Result<T, Step>,
    ) -> Result<Option<T>, TpmError> {
        let pin = auth_of(pin)?;
        let key = self.load_root(root, unlock)?;
        let outcome = self
            .context
            .tr_set_auth(key.into(), pin)
            .map_err(Step::from)
            .and_then(|()| self.under_root(key, RootAuth::Pin, operation));
        let _ = self.context.flush_context(key.into());
        settle(outcome)
    }

    /// Runs `operation` with R loaded at `key` and opened as `how` says, in one salted session that
    /// is gone after it. The caller unloads R.
    fn under_root<T>(
        &mut self,
        key: KeyHandle,
        how: RootAuth<'_>,
        operation: impl FnOnce(&mut Self, &OpenRoot<'_>) -> Result<T, Step>,
    ) -> Result<T, Step> {
        let session = self.encrypted_session(key)?;
        let done = operation(self, &OpenRoot { key, session, how });
        self.end(session);
        done
    }

    /// Runs `command`, which uses the root key of `root`. Its parameters are encrypted in the
    /// operation's session either way. With the PIN, that session authorises R too, and a refused
    /// PIN is [`Step::WrongAuth`]. Through the match branch, a policy session made for this one
    /// command authorises R ([`Tpm::match_session`]), and any refusal is a failure: no password is
    /// tried.
    pub(super) fn with_root<T>(
        &mut self,
        root: &OpenRoot<'_>,
        command: impl FnOnce(&mut Context) -> tss_esapi::Result<T>,
    ) -> Result<T, Step> {
        self.encrypt(root.session, true, true)?;
        match &root.how {
            RootAuth::Pin => Ok(self
                .context
                .execute_with_session(Some(root.session), command)?),
            RootAuth::Match {
                index,
                agent,
                agent_auth,
            } => {
                let policy = self.match_session(root.key, *index, agent.clone(), agent_auth)?;
                let done = self.context.execute_with_sessions(
                    (Some(policy.into()), Some(root.session), None),
                    command,
                );
                self.end(policy.into());
                done.map_err(|error| Step::Tpm(classify(error)))
            }
        }
    }

    /// A policy session that satisfies R's match branch for one command: `PolicyNV(U == 1)` on U
    /// open at `index`, then `PolicySigned` by A over this session's own TPM nonce. A is loaded
    /// from `agent` only to sign, and unloaded before the session is used: the command may need a
    /// free object slot, and a TPM may have as few as three (swtpm has), as in `use_by_match`.
    fn match_session(
        &mut self,
        r: KeyHandle,
        index: NvIndexHandle,
        (public, private): (Public, Private),
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<PolicySession, TpmError> {
        let a = self.load_under_primary(public, private)?;
        let policy = match self.policy_session(SessionType::Policy) {
            Ok(policy) => policy,
            Err(error) => {
                let _ = self.context.flush_context(a.into());
                return Err(error);
            }
        };
        let steps = self
            .context
            .tr_sess_get_nonce_tpm(policy.into())
            .map_err(classify)
            .and_then(|nonce| {
                let signature = self.sign_policy(r, a, agent_auth, &nonce)?;
                self.match_steps(policy, index, r, a, nonce, signature)
            });
        let _ = self.context.flush_context(a.into());
        match steps {
            Ok(()) => Ok(policy),
            Err(error) => {
                self.end(policy.into());
                Err(error)
            }
        }
    }

    /// Runs `operation` under the root key of `root`, opened through the match branch of `unlock`
    /// with A from `agent`: `Ok(None)`, with nothing sent to open R, when the window is closed.
    /// A refusal is an error, never `None`: `None` says only that the window is closed.
    pub(super) fn by_match<T>(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
        operation: impl FnOnce(&mut Self, &OpenRoot<'_>) -> Result<T, Step>,
    ) -> Result<Option<T>, TpmError> {
        if unlock.match_branch.is_none() {
            return Err(TpmError::Failed(
                "this root key has no match branch".to_string(),
            ));
        }
        let agent_public = Public::unmarshall(&agent.public).map_err(failed)?;
        check_agent_key_template(&agent_public)?;
        let agent_private = Private::try_from(agent.private.clone()).map_err(failed)?;
        if self.window(unlock)? != Some(1) {
            return Ok(None);
        }
        let r = self.load_root(root, Some(unlock))?;
        let outcome = match self.open_index(unlock.index) {
            Ok(index) => {
                let how = RootAuth::Match {
                    index,
                    agent: (agent_public, agent_private),
                    agent_auth,
                };
                let done = self.under_root(r, how, operation);
                self.close_index(index);
                done
            }
            Err(error) => Err(Step::Tpm(error)),
        };
        let _ = self.context.flush_context(r.into());
        match outcome {
            Ok(done) => Ok(Some(done)),
            Err(Step::WrongAuth) => Err(TpmError::Failed(
                "the TPM refused the root key's match branch".to_string(),
            )),
            Err(Step::Tpm(error)) => Err(error),
        }
    }

    /// The keyed hash of `rp_id_hash` with the site key loaded at `site`, in the operation's
    /// `session`, which encrypts the answer.
    fn hmac_with(
        &mut self,
        session: AuthSession,
        site: KeyHandle,
        rp_id_hash: &[u8; 32],
    ) -> Result<Digest, Step> {
        let input = MaxBuffer::try_from(rp_id_hash.to_vec())?;
        self.encrypt(session, true, true)?;
        Ok(self.context.execute_with_session(Some(session), |c| {
            c.hmac(site.into(), input, HashingAlgorithm::Sha256)
        })?)
    }
}

/// The template of a passkey key: an ECC key on NIST P-256 that signs with ECDSA over SHA-256,
/// made by the TPM (`sensitiveDataOrigin`) and bound to it (`fixedTPM`, `fixedParent`), used with
/// its password (`userWithAuth`), and exempt from the TPM's lockout (`noDA`), so that a refusal
/// for another relying party counts nothing (spike 0119; ADR-0029, decision 5). No policy, not
/// restricted. Today this is the shape of the Agent's key A too; it is named apart so that either
/// can change alone.
fn credential_template() -> Result<Public, tss_esapi::Error> {
    agent_key_template()
}

/// Refuses a passkey key that is not one [`credential_template`] makes: another type or curve, a
/// policy, or other attributes. Above all one without `noDA`, whose refusals would count in the
/// lockout (`a_passkey_key_without_no_da_is_refused`); one without `sensitiveDataOrigin`, whose
/// private key whoever made the blob chose (`a_passkey_key_the_tpm_did_not_make_is_refused`); and
/// one with a policy, which could be a way to use it without its relying party's value
/// (`a_passkey_key_with_a_policy_is_refused`). Only the `unique` field is left out: the TPM fills
/// it in.
fn check_credential_template(public: &Public) -> Result<(), TpmError> {
    let want = credential_template().map_err(failed)?;
    match (public, &want) {
        (
            Public::Ecc {
                object_attributes,
                name_hashing_algorithm,
                auth_policy,
                parameters,
                ..
            },
            Public::Ecc {
                object_attributes: want_attributes,
                name_hashing_algorithm: want_name,
                auth_policy: want_policy,
                parameters: want_parameters,
                ..
            },
        ) if object_attributes == want_attributes
            && name_hashing_algorithm == want_name
            && auth_policy == want_policy
            && parameters == want_parameters =>
        {
            Ok(())
        }
        _ => Err(TpmError::Failed(
            "the passkey key is not one this provider made".to_string(),
        )),
    }
}

/// Refuses a site key that is not one [`proof_template`] makes
/// (`a_site_key_of_another_template_is_refused`): one whose secret the TPM did not make could give
/// a passkey key's password without the TPM.
fn check_site_key_template(public: &Public) -> Result<(), TpmError> {
    check_proof_key_template(public, "the site key is not one this provider made")
}

/// The public and private parts of a site key's blobs, checked.
fn site_key_parts(blobs: &Blobs) -> Result<(Public, Private), TpmError> {
    let public = Public::unmarshall(&blobs.public).map_err(failed)?;
    check_site_key_template(&public)?;
    let private = Private::try_from(blobs.private.clone()).map_err(failed)?;
    Ok((public, private))
}

/// The public and private parts of a passkey key's blobs, checked.
fn credential_parts(blobs: &Blobs) -> Result<(Public, Private), TpmError> {
    let public = Public::unmarshall(&blobs.public).map_err(failed)?;
    check_credential_template(&public)?;
    let private = Private::try_from(blobs.private.clone()).map_err(failed)?;
    Ok((public, private))
}

/// The answer of an operation under the root key: a wrong PIN is `None`.
fn settle<T>(outcome: Result<T, Step>) -> Result<Option<T>, TpmError> {
    match outcome {
        Ok(done) => Ok(Some(done)),
        Err(Step::WrongAuth) => Ok(None),
        Err(Step::Tpm(error)) => Err(error),
    }
}

/// The uncompressed public point of a passkey key.
fn point_of(public: &Public) -> Result<[u8; 65], TpmError> {
    let Public::Ecc { unique, .. } = public else {
        return Err(failed("a passkey key that is not an ECC key"));
    };
    let mut point = [0_u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&left_padded(unique.x().value())?);
    point[33..].copy_from_slice(&left_padded(unique.y().value())?);
    Ok(point)
}

/// A number of at most 32 bytes, big endian, padded on the left to 32: the TPM leaves out leading
/// zero bytes.
fn left_padded(bytes: &[u8]) -> Result<[u8; 32], TpmError> {
    let mut padded = [0_u8; 32];
    let start = padded
        .len()
        .checked_sub(bytes.len())
        .ok_or_else(|| failed("a number longer than 32 bytes"))?;
    padded[start..].copy_from_slice(bytes);
    Ok(padded)
}

#[cfg(test)]
mod tests;
