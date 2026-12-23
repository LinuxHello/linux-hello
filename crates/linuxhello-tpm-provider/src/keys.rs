//! The TPM key service: a user's root key, a non-primary child of a storage primary, whose
//! authorisation is the stretched PIN (ADR-0021, spike 0011).
//!
//! In plain words: the TPM keeps a key for each user that only opens for that user's PIN. The PIN
//! never reaches this module as typed: the caller passes the 32 bytes it got from the stretching
//! function. The key itself is stored as two blobs on disk that only this TPM can open; this module
//! makes them, checks a PIN against them, and changes the PIN without making a new key.
//!
//! Why a child of a primary and not a primary: a primary key cannot have its authorisation changed
//! in place (spike 0011), and the PIN must be changeable without losing the keys under it.
//!
//! How a PIN is checked: the root key loads under the primary without its own authorisation; using
//! it as a parent (here: making a throwaway child) needs its authorisation, so the TPM itself
//! decides. A wrong PIN is refused by the TPM and counts in the TPM's own dictionary-attack
//! counter; the Agent keeps its own per-user counter in front of this (P-14) and never resets the
//! TPM's.
//!
//! How the PIN-derived value is kept off the TPM interface: every command that carries or proves an
//! authorisation value runs in a salted HMAC session with parameter encryption. The session key is
//! agreed by encrypting a random salt to a key of the TPM, so someone who records the bytes
//! between this process and the TPM cannot derive it. A check and a change salt to the user's root
//! key, whose public half comes from the record; an enrolment, with no record yet, to the storage
//! primary (see `Tpm::encrypted_session`). A value that is *sent* (a new key's, the new
//! value of a change) is encrypted with that key; a value that is *proved* (the current one) is only
//! the key of an HMAC and is never sent. A plain password session would put it on the interface
//! in clear (`tpm_sessions_encrypt_the_authorisation_value` and its control).
//!
//! The provider also makes the Agent's own key, A: a signing key under the same primary, exempt
//! from the TPM's lockout, which the match branch of the root key will ask to sign each use
//! (ADR-0029, decision 4). Its password is a random value the Agent keeps.
//!
//! It also makes each user's unlock index U, one byte in the TPM that only the PIN writes and that
//! a reboot empties, with the PIN-proof key K that proves the PIN to it (ADR-0029, decisions 2 and
//! 3; the nested module `unlock`).
//!
//! And it makes each passkey key, a child of the root key whose password the TPM derives from the
//! relying party with the user's site key, so the TPM refuses it for any other relying party, and
//! signs with it (spike 0119, P-03; the nested module `credential`).
//!
//! And it seals the password of the person's passkey file under the root key, and gives it back with
//! the PIN or, in the unlock window, for a match (ADR-0035; the nested module `sealed`).
//!
//! Not here yet: persistent handles (the blobs are kept on disk, so a primary is made again,
//! identically, from the owner hierarchy's seed, when needed).
//!
//! C4 component: `tpmKeys` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::str::FromStr;

use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType};
use tss_esapi::handles::KeyHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, CapabilityData, Digest, EccPoint, EccScheme, HashScheme, KeyDerivationFunctionScheme,
    KeyedHashScheme, MaxBuffer, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    PublicKeyedHashParameters, RsaExponent, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::utils::{create_restricted_decryption_rsa_public, TpmsContext};
use tss_esapi::{Context, TctiNameConf};

use zeroize::Zeroizing;

use crate::wire::TpmLimits;

pub use crate::wire::{Blobs, AUTH_BYTES};
pub use credential::Credential;
pub use unlock::Unlock;

mod credential;
mod sealed;
mod unlock;

/// How many wrong tries before its limit the TPM is left alone: the provider never spends the last
/// one, so that no PIN, and no loop of wrong and right PINs, can drive the TPM into a lockout that
/// only an administrator ends (#345, review finding R-02).
pub const RESERVED_TRIES: u32 = 1;

/// Whether a check of a PIN may be made when the TPM has counted `counter` wrong tries of `limit`:
/// only if one more wrong try would still be [`RESERVED_TRIES`] short of the limit. A limit of zero
/// leaves no room, which is the safe reading of a TPM that says nothing useful
/// (`the_last_try_before_the_limit_is_never_spent`).
pub fn has_room(counter: u32, limit: u32) -> bool {
    counter.saturating_add(RESERVED_TRIES) < limit
}

/// Why a TPM operation did not give an answer about the PIN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmError {
    /// The TPM is in dictionary-attack lockout: it refuses every authorisation for a while,
    /// whatever the PIN is.
    Locked,
    /// Anything else: no TPM, a refused command, a damaged blob. The text is the TPM stack's own and
    /// carries no PIN.
    Failed(String),
}

/// A connection to a TPM, with the storage primary the root keys hang under.
///
/// The primary is not kept loaded. The kernel's resource manager saves and restores every loaded
/// key around each command, which costs far more than the command itself (spike 0154), so a key is
/// loaded only while a command needs it (`the_storage_primary_is_loaded_only_while_a_command_names_it`).
pub struct Tpm {
    /// The TSS2 context.
    context: Context,
    /// The storage primary of the owner hierarchy, as the TPM saved it: encrypted by this TPM, and
    /// of use to no other.
    saved_primary: TpmsContext,
    /// The primary while [`Tpm::with_primary`] has it loaded.
    loaded_primary: Option<KeyHandle>,
}

impl Tpm {
    /// Connects to the TPM named by `tcti` (for example `device:/dev/tpmrm0` or
    /// `swtpm:host=127.0.0.1,port=2321`) and makes the storage primary. The same template gives the
    /// same primary every time, so nothing about it is stored.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when there is no TPM or it refuses.
    pub fn open(tcti: &str) -> Result<Self, TpmError> {
        let tcti = TctiNameConf::from_str(tcti).map_err(failed)?;
        let mut context = Context::new(tcti).map_err(failed)?;
        let primary = make_primary(&mut context).map_err(failed)?;
        let saved = context.context_save(primary.into());
        let _ = context.flush_context(primary.into());
        Ok(Self {
            context,
            saved_primary: saved.map_err(failed)?,
            loaded_primary: None,
        })
    }

    /// Runs `step` with the storage primary loaded, and unloads it after. Within `step` a second
    /// call uses the primary that is loaded already, so it never takes two of the few places a TPM
    /// has for keys.
    ///
    /// A saved primary that the TPM no longer takes is made again, from the same template: the TPM
    /// forgets what it saved when it is reset, and the same template gives the same key
    /// (`a_primary_the_tpm_has_forgotten_is_made_again`).
    fn with_primary<T>(
        &mut self,
        step: impl FnOnce(&mut Self, KeyHandle) -> Result<T, TpmError>,
    ) -> Result<T, TpmError> {
        if let Some(primary) = self.loaded_primary {
            return step(self, primary);
        }
        let primary = match self.context.context_load(self.saved_primary.clone()) {
            Ok(handle) => KeyHandle::from(handle),
            Err(_) => {
                let made = make_primary(&mut self.context).map_err(classify)?;
                if let Ok(saved) = self.context.context_save(made.into()) {
                    self.saved_primary = saved;
                }
                made
            }
        };
        self.loaded_primary = Some(primary);
        let done = step(self, primary);
        self.loaded_primary = None;
        let _ = self.context.flush_context(primary.into());
        done
    }

    /// Loads a key of the storage primary from its two halves. Loading names no secret, and the
    /// primary has an empty password that everybody knows, so it is given as it is; a session made
    /// for it would be two commands more and protect nothing.
    fn load_under_primary(
        &mut self,
        public: Public,
        private: Private,
    ) -> Result<KeyHandle, TpmError> {
        self.with_primary(|tpm, primary| {
            tpm.context
                .execute_with_session(Some(AuthSession::Password), |c| {
                    c.load(primary, private, public)
                })
                .map_err(classify)
        })
    }

    /// The limits the TPM reports for wrong authorisations, read from the TPM at each call. Only
    /// reads; changes nothing.
    ///
    /// An administrator can change these at any time (`tpm2_dictionarylockout`), so they are asked
    /// with `GetCapability` itself: `Context::get_tpm_property` of tss-esapi keeps every value it
    /// once read for the life of the connection, and the provider keeps one connection for its
    /// whole life (`the_limits_follow_a_change_made_while_the_provider_runs`).
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when the TPM does not report a value.
    pub fn limits(&mut self) -> Result<TpmLimits, TpmError> {
        // The three are consecutive variable properties, from TPM2_PT_MAX_AUTH_FAIL on.
        let (data, _) = self
            .context
            .execute_without_session(|ctx| {
                ctx.get_capability(
                    CapabilityType::TpmProperties,
                    PropertyTag::MaxAuthFail.into(),
                    3,
                )
            })
            .map_err(classify)?;
        let CapabilityData::TpmProperties(properties) = data else {
            return Err(TpmError::Failed(
                "the TPM answered with another kind of data".to_string(),
            ));
        };
        let read = |tag: PropertyTag, name: &str| -> Result<u32, TpmError> {
            properties
                .find(tag)
                .map(|property| property.value())
                .ok_or_else(|| TpmError::Failed(format!("the TPM does not report {name}")))
        };
        Ok(TpmLimits {
            max_tries: read(PropertyTag::MaxAuthFail, "its attempt limit")?,
            interval_secs: read(PropertyTag::LockoutInterval, "its lockout interval")?,
            recovery_secs: read(PropertyTag::LockoutRecovery, "its lockout recovery")?,
        })
    }

    /// The TPM's counter of wrong authorisations and the number at which it locks, for the whole
    /// machine: `(counter, limit)`. The counter only falls with time (every `interval` seconds of
    /// [`TpmLimits`]), whatever the right PINs that follow a wrong one.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when the TPM does not report them.
    pub fn counters(&mut self) -> Result<(u32, u32), TpmError> {
        let (data, _) = self
            .context
            .execute_without_session(|ctx| {
                ctx.get_capability(
                    CapabilityType::TpmProperties,
                    PropertyTag::LockoutCounter.into(),
                    2,
                )
            })
            .map_err(classify)?;
        let CapabilityData::TpmProperties(properties) = data else {
            return Err(TpmError::Failed(
                "the TPM answered with another kind of data".to_string(),
            ));
        };
        let read = |tag: PropertyTag, name: &str| -> Result<u32, TpmError> {
            properties
                .find(tag)
                .map(|property| property.value())
                .ok_or_else(|| TpmError::Failed(format!("the TPM does not report {name}")))
        };
        Ok((
            read(PropertyTag::LockoutCounter, "its counter of wrong tries")?,
            read(PropertyTag::MaxAuthFail, "its attempt limit")?,
        ))
    }

    /// Whether a check of a PIN may be made without risking the lockout of everyone: see
    /// [`has_room`].
    ///
    /// # Errors
    ///
    /// As [`Tpm::counters`].
    pub fn has_headroom(&mut self) -> Result<bool, TpmError> {
        let (counter, limit) = self.counters()?;
        Ok(has_room(counter, limit))
    }

    /// Makes a root key whose authorisation is `auth`.
    ///
    /// # Errors
    ///
    /// [`TpmError`] when the TPM refuses.
    pub fn enrol(&mut self, auth: &[u8; AUTH_BYTES]) -> Result<Blobs, TpmError> {
        let auth = auth_of(auth)?;
        // There is no record yet to name a key to trust, so this one session is salted to the
        // primary, whose public area is the TPM's own answer (R-25, #367).
        let created = self.with_primary(|tpm, primary| {
            let session = tpm.encrypted_session(primary)?;
            let created = tpm.context.execute_with_session(Some(session), |c| {
                c.create(primary, storage_template()?, Some(auth), None, None, None)
            });
            tpm.end(session);
            created.map_err(classify)
        })?;
        blobs_of(&created.out_public, &created.out_private)
    }

    /// Makes the Agent's own key, A (of the template `agent_key_template`), whose password is `auth`, and returns
    /// its blobs (ADR-0029, decision 4). The password crosses the TPM interface only in a session
    /// salted to the primary, as for [`Tpm::enrol`] and for the same reason: there is no record yet
    /// to name a key to trust (`tpm_sessions_encrypt_the_value_of_the_agent_key`). The key is not
    /// loaded, and nothing counts in the TPM's dictionary-attack counter. The key the TPM answers
    /// with is checked against the template before its blobs are handed out, so the Agent never
    /// stores a key of another shape.
    ///
    /// # Errors
    ///
    /// [`TpmError`] when the TPM refuses, or answers with a key that is not of the template.
    pub fn make_agent_key(&mut self, auth: &[u8; AUTH_BYTES]) -> Result<Blobs, TpmError> {
        let auth = auth_of(auth)?;
        let created = self.with_primary(|tpm, primary| {
            let session = tpm.encrypted_session(primary)?;
            let created = tpm.context.execute_with_session(Some(session), |c| {
                c.create(primary, agent_key_template()?, Some(auth), None, None, None)
            });
            tpm.end(session);
            created.map_err(classify)
        })?;
        check_agent_key_template(&created.out_public)?;
        blobs_of(&created.out_public, &created.out_private)
    }

    /// Whether `auth` is the authorisation of the root key in `blobs`. A wrong one is `Ok(false)` and
    /// counts in the TPM's dictionary-attack counter.
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] while the TPM is in lockout; [`TpmError::Failed`] for a blob that does
    /// not load or any other refusal. Neither is a wrong PIN.
    pub fn verify(&mut self, blobs: &Blobs, auth: &[u8; AUTH_BYTES]) -> Result<bool, TpmError> {
        self.verify_bound(blobs, auth, None)
    }

    /// [`Tpm::verify`] for a root key that may have the match branch of `unlock` as its policy
    /// (ADR-0029, decision 1; [`Tpm::enrol_with_unlock`]). The PIN works on such a key exactly as
    /// on one without a policy (`the_pin_still_opens_a_root_key_with_the_match_branch`).
    ///
    /// # Errors
    ///
    /// As [`Tpm::verify`], and [`TpmError::Failed`] for a root key whose policy is neither empty
    /// nor the match branch of `unlock` (`a_root_key_with_a_policy_of_another_shape_is_refused`).
    pub fn verify_bound(
        &mut self,
        blobs: &Blobs,
        auth: &[u8; AUTH_BYTES],
        unlock: Option<&Unlock>,
    ) -> Result<bool, TpmError> {
        let key = self.load_root(blobs, unlock)?;
        let session = match self.encrypted_session(key) {
            Ok(session) => session,
            Err(error) => {
                let _ = self.context.flush_context(key.into());
                return Err(error);
            }
        };
        let outcome = self.use_as_parent(key, auth, session);
        let _ = self.context.flush_context(key.into());
        match outcome {
            Ok(()) => Ok(true),
            Err(error) if is_wrong_auth(&error) => Ok(false),
            Err(error) => Err(classify(error)),
        }
    }

    /// Changes the authorisation of the root key from `old` to `new` without making a new key; the
    /// keys under it keep loading. Returns the new blobs; the old ones still open with the old
    /// authorisation (deleting them is the only revocation, spike 0011).
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] with a wrong `old` (the TPM refuses) or any other refusal;
    /// [`TpmError::Locked`] in lockout.
    pub fn change_auth(
        &mut self,
        blobs: &Blobs,
        old: &[u8; AUTH_BYTES],
        new: &[u8; AUTH_BYTES],
    ) -> Result<Blobs, TpmError> {
        self.change_auth_bound(blobs, old, new, None)
    }

    /// [`Tpm::change_auth`] for a root key that may have the match branch of `unlock` as its
    /// policy. The policy stays: the match branch still opens the key after a PIN change
    /// (`a_pin_change_keeps_the_match_branch`). K's password is not changed here.
    ///
    /// # Errors
    ///
    /// As [`Tpm::change_auth`], and [`TpmError::Failed`] for a root key whose policy is neither
    /// empty nor the match branch of `unlock`.
    pub fn change_auth_bound(
        &mut self,
        blobs: &Blobs,
        old: &[u8; AUTH_BYTES],
        new: &[u8; AUTH_BYTES],
        unlock: Option<&Unlock>,
    ) -> Result<Blobs, TpmError> {
        let old = auth_of(old)?;
        let new = auth_of(new)?;
        let key = self.load_root(blobs, unlock)?;
        let changed = self.with_primary(|tpm, primary| {
            let session = tpm.encrypted_session(key)?;
            let changed = tpm.context.tr_set_auth(key.into(), old).and_then(|()| {
                tpm.context.execute_with_session(Some(session), |c| {
                    c.object_change_auth(key.into(), primary.into(), new)
                })
            });
            tpm.end(session);
            changed.map_err(classify)
        });
        let _ = self.context.flush_context(key.into());
        let private = changed?;
        let public = Public::unmarshall(&blobs.public).map_err(failed)?;
        blobs_of(&public, &private)
    }

    /// Whether the root key of `blobs` loads under this TPM's storage primary. It does not when the
    /// TPM was cleared since the key was made (a cleared TPM has a new seed, so the primary is
    /// another one and the wrapped blob fails its integrity check), when the TPM was replaced, and
    /// when the blob is damaged; the check cannot tell these apart. Needs no PIN and counts nothing
    /// in the dictionary-attack counter.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] for a refusal that is not an integrity failure (no answer from the TPM,
    /// a blob that is not a key at all); [`TpmError::Locked`] in lockout.
    pub fn root_key_loads(&mut self, blobs: &Blobs) -> Result<bool, TpmError> {
        self.root_key_loads_bound(blobs, None)
    }

    /// [`Tpm::root_key_loads`] for a root key that may have the match branch recorded in `unlock` as
    /// its policy (`check_template`; `a_bound_root_key_is_seen_to_load`).
    ///
    /// # Errors
    ///
    /// As [`Tpm::root_key_loads`]; a policy that is neither empty nor `unlock`'s match branch is
    /// [`TpmError::Failed`].
    pub fn root_key_loads_bound(
        &mut self,
        blobs: &Blobs,
        unlock: Option<&Unlock>,
    ) -> Result<bool, TpmError> {
        let public = Public::unmarshall(&blobs.public).map_err(failed)?;
        check_template(
            &public,
            unlock.and_then(|unlock| unlock.match_branch.as_ref()),
        )?;
        let private = Private::try_from(blobs.private.clone()).map_err(failed)?;
        self.with_primary(|tpm, primary| {
            let loaded = tpm
                .context
                .execute_with_session(Some(AuthSession::Password), |c| {
                    c.load(primary, private, public)
                });
            match loaded {
                Ok(key) => {
                    let _ = tpm.context.flush_context(key.into());
                    Ok(true)
                }
                Err(tss_esapi::Error::Tss2Error(rc))
                    if rc.kind() == Some(Tss2ResponseCodeKind::Integrity) =>
                {
                    Ok(false)
                }
                Err(error) => Err(classify(error)),
            }
        })
    }

    /// The keyed hashes of `inputs`, made in the TPM with the user's *history key* (ADR-0021,
    /// amendment of 2026-12-04), and that key's blobs. The history key is a child of the root key in
    /// `blobs` made with `proof_template`; without `key` it is made now. Loading it, or making it,
    /// needs the root key's authorisation, so a wrong `auth` gives no hashes, counts in the TPM's
    /// dictionary-attack counter like any wrong PIN, and is `Ok(None)`
    /// (`a_history_hash_needs_the_current_pin`). A `key` that is not a key this provider makes is
    /// refused before the TPM is asked, so a record cannot bring a key whose secret is known
    /// (`a_history_key_of_another_template_is_refused`). Every session is salted to the root key the
    /// record names and encrypts the values both ways.
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] in lockout; [`TpmError::Failed`] for a key that is refused, does not
    /// load under this root key, or any other refusal.
    pub fn history_macs(
        &mut self,
        blobs: &Blobs,
        auth: &[u8; AUTH_BYTES],
        key: Option<&Blobs>,
        inputs: &[Zeroizing<[u8; AUTH_BYTES]>],
    ) -> Result<Option<KeyAndMacs>, TpmError> {
        self.history_macs_bound(blobs, None, auth, key, inputs)
    }

    /// [`Tpm::history_macs`] for a root key that may have the match branch recorded in `unlock` as
    /// its policy (`check_template`). The history key is loaded with the root key's password, as
    /// without the branch: the root key keeps `userWithAuth` (ADR-0029, decision 1;
    /// `a_bound_root_key_keeps_its_pin_history`).
    ///
    /// # Errors
    ///
    /// As [`Tpm::history_macs`].
    pub fn history_macs_bound(
        &mut self,
        blobs: &Blobs,
        unlock: Option<&Unlock>,
        auth: &[u8; AUTH_BYTES],
        key: Option<&Blobs>,
        inputs: &[Zeroizing<[u8; AUTH_BYTES]>],
    ) -> Result<Option<KeyAndMacs>, TpmError> {
        let kept = match key {
            Some(key) => {
                let public = Public::unmarshall(&key.public).map_err(failed)?;
                check_history_template(&public)?;
                let private = Private::try_from(key.private.clone()).map_err(failed)?;
                Some((public, private))
            }
            None => None,
        };
        let root = self.load_root(blobs, unlock)?;
        let outcome = self.history_macs_under(root, auth, kept, inputs);
        let _ = self.context.flush_context(root.into());
        match outcome {
            Ok(done) => Ok(Some(done)),
            Err(Step::WrongAuth) => Ok(None),
            Err(Step::Tpm(error)) => Err(error),
        }
    }

    /// [`Tpm::history_macs`] once the root key is loaded at `root`.
    fn history_macs_under(
        &mut self,
        root: KeyHandle,
        auth: &[u8; AUTH_BYTES],
        kept: Option<(Public, Private)>,
        inputs: &[Zeroizing<[u8; AUTH_BYTES]>],
    ) -> Result<KeyAndMacs, Step> {
        self.context.tr_set_auth(root.into(), auth_of(auth)?)?;
        let (public, private) = match kept {
            Some(pair) => pair,
            None => {
                let session = self.encrypted_session(root)?;
                let created = self.context.execute_with_session(Some(session), |c| {
                    c.create(root, proof_template()?, None, None, None, None)
                });
                self.end(session);
                let created = created?;
                (created.out_public, created.out_private)
            }
        };
        let key_blobs = blobs_of(&public, &private)?;
        let session = self.encrypted_session(root)?;
        let loaded = self
            .context
            .execute_with_session(Some(session), |c| c.load(root, private, public));
        self.end(session);
        let history_key = loaded?;
        let macs = self.macs_with(root, history_key, inputs);
        let _ = self.context.flush_context(history_key.into());
        Ok((key_blobs, macs?))
    }

    /// The keyed hash of each input with the loaded history key, each in its own session salted to
    /// the root key, so the input is encrypted on its way to the TPM and the hash on its way back.
    fn macs_with(
        &mut self,
        root: KeyHandle,
        history_key: KeyHandle,
        inputs: &[Zeroizing<[u8; AUTH_BYTES]>],
    ) -> Result<Vec<[u8; AUTH_BYTES]>, Step> {
        let mut macs = Vec::with_capacity(inputs.len());
        for input in inputs {
            let buffer = MaxBuffer::try_from(input.to_vec()).map_err(failed)?;
            let session = self.encrypted_session(root)?;
            let mac = self.context.execute_with_session(Some(session), |c| {
                c.hmac(history_key.into(), buffer, HashingAlgorithm::Sha256)
            });
            self.end(session);
            let mac: [u8; AUTH_BYTES] = mac?
                .value()
                .try_into()
                .map_err(|_| failed("a keyed hash of another length"))?;
            macs.push(mac);
        }
        Ok(macs)
    }

    /// Loads the root key of `blobs` under the primary. Its policy must be empty, or the match
    /// branch recorded in `unlock` ([`check_template`]).
    fn load_root(&mut self, blobs: &Blobs, unlock: Option<&Unlock>) -> Result<KeyHandle, TpmError> {
        let public = Public::unmarshall(&blobs.public).map_err(failed)?;
        check_template(
            &public,
            unlock.and_then(|unlock| unlock.match_branch.as_ref()),
        )?;
        let private = Private::try_from(blobs.private.clone()).map_err(failed)?;
        self.load_under_primary(public, private)
    }

    /// Uses the loaded root key as a parent, which needs its authorisation: makes a throwaway child
    /// and discards it. The child is a keyed-hash key ([`proof_template`]): the TPM checks the
    /// parent's authorisation as for any child, and a wrong one counts in its dictionary-attack
    /// counter the same way, but no RSA prime search is made, which on a hardware TPM can take
    /// seconds (#376).
    fn use_as_parent(
        &mut self,
        key: KeyHandle,
        auth: &[u8; AUTH_BYTES],
        session: AuthSession,
    ) -> Result<(), tss_esapi::Error> {
        let auth = Auth::try_from(auth.to_vec())?;
        self.context.tr_set_auth(key.into(), auth)?;
        let created = self
            .context
            .execute_with_session(Some(session), |c| {
                c.create(key, proof_template()?, None, None, None, None)
            })
            .map(|_| ());
        self.end(session);
        created
    }

    /// A salted HMAC session whose parameters are encrypted both ways, with AES-128 in CFB mode and
    /// SHA-256. The salt is encrypted to `salt_key`, so the session key cannot be derived from what
    /// crosses the TPM interface. One session serves one operation, however many commands that is:
    /// both sides choose a new nonce for each command, which the encryption and the HMAC depend on.
    /// [`Self::end`] removes it.
    ///
    /// Which key: a check and a change salt to the root key they loaded from the record, an
    /// enrolment to the primary. The TPM stack encrypts the salt to the public area it holds for the
    /// key. For a key loaded with `Load` that is the public area the caller gave, from the record,
    /// and the stack refuses the load when the TPM names another key (tpm2-tss 4.1.3,
    /// `Esys_Load_Finish`). For the primary it is whatever the TPM answered, so an active interposer
    /// on the TPM interface could answer with a key of its own and open the salt. Salting a check
    /// and a change to the record's key leaves only the enrolment, made once and before any record
    /// exists, open to that
    /// (`a_check_and_a_change_salt_their_session_to_the_key_the_record_names`, R-25, #367).
    fn encrypted_session(&mut self, salt_key: KeyHandle) -> Result<AuthSession, TpmError> {
        self.salted_session(salt_key, true, true)
    }

    /// A salted HMAC session as [`Self::encrypted_session`], which encrypts the command's first
    /// parameter only when `question` and the answer's only when `answer`. The TPM refuses to
    /// encrypt what is not a sized buffer: `Sign` answers with a signature, and `Unseal` has no
    /// parameter to encrypt.
    fn salted_session(
        &mut self,
        salt_key: KeyHandle,
        question: bool,
        answer: bool,
    ) -> Result<AuthSession, TpmError> {
        let session = self
            .context
            .start_auth_session(
                Some(salt_key),
                None,
                None,
                SessionType::Hmac,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(classify)?
            .ok_or_else(|| TpmError::Failed("the TPM gave no session".to_string()))?;
        if let Err(error) = self.encrypt(session, question, answer) {
            self.end(session);
            return Err(failed(error));
        }
        Ok(session)
    }

    /// Says what the next commands in `session` encrypt: their first parameter if `question`, that
    /// of the answer if `answer`. Asks the TPM nothing.
    fn encrypt(
        &mut self,
        session: AuthSession,
        question: bool,
        answer: bool,
    ) -> Result<(), tss_esapi::Error> {
        let (attributes, mask) = SessionAttributesBuilder::new()
            .with_decrypt(question)
            .with_encrypt(answer)
            .build();
        self.context
            .tr_sess_set_attributes(session, attributes, mask)
    }

    /// Removes a session that a command did not consume (a refused command leaves it). An error is
    /// ignored: the TPM drops the oldest session when it runs out of slots.
    fn end(&mut self, session: AuthSession) {
        let handle: tss_esapi::handles::SessionHandle = session.into();
        let _ = self.context.flush_context(handle.into());
    }
}

/// Makes the storage primary. It has an empty password and the owner hierarchy's too, and its
/// template is public, so no session protects anything here.
fn make_primary(context: &mut Context) -> Result<KeyHandle, tss_esapi::Error> {
    context
        .execute_with_session(Some(AuthSession::Password), |c| {
            c.create_primary(
                Hierarchy::Owner,
                storage_template()?,
                None,
                None,
                None,
                None,
            )
        })
        .map(|made| made.key_handle)
}

/// The template of the primary and of the root keys: a restricted RSA 2048 storage key with AES-128
/// protection of what is under it, as the SRK is.
fn storage_template() -> Result<Public, tss_esapi::Error> {
    create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::AES_128_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::default(),
    )
}

/// [`storage_template`] with `policy` as its authorisation policy: the root key with the match
/// branch (ADR-0029, decision 1). Its password, and `userWithAuth`, stay as they are, so the PIN
/// opens it without a policy session.
fn root_template(policy: Digest) -> Result<Public, tss_esapi::Error> {
    match storage_template()? {
        Public::Rsa {
            object_attributes,
            name_hashing_algorithm,
            parameters,
            unique,
            ..
        } => PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Rsa)
            .with_name_hashing_algorithm(name_hashing_algorithm)
            .with_object_attributes(object_attributes)
            .with_auth_policy(policy)
            .with_rsa_parameters(parameters)
            .with_rsa_unique_identifier(unique)
            .build(),
        _ => Err(tss_esapi::Error::WrapperError(
            tss_esapi::WrapperErrorKind::InconsistentParams,
        )),
    }
}

/// The template of the throwaway child that proves a PIN: an HMAC key (keyed hash, SHA-256) that
/// the TPM makes from random bytes, which costs no prime search
/// (`a_pin_is_proved_with_a_keyed_hash_child_and_no_rsa_key_is_made`, #376). For a check it is never
/// loaded or kept; only its creation matters, because creating any child needs the parent's
/// authorisation. The same template makes the user's history key, which is kept
/// ([`Tpm::history_macs`]).
fn proof_template() -> Result<Public, tss_esapi::Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
            KeyedHashScheme::HMAC_SHA_256,
        ))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
}

/// The template of the Agent's own key, A (ADR-0029, decision 4): an ECC key on NIST P-256 that
/// signs with ECDSA over SHA-256, made by the TPM (`sensitiveDataOrigin`) and bound to it
/// (`fixedTPM`, `fixedParent`), used with its password (`userWithAuth`), and exempt from the TPM's
/// lockout (`noDA`), so that a fault in the Agent cannot lock the TPM for everyone. It is not
/// restricted, because it must sign the TPM's nonce for `PolicySigned`, and it has no policy.
fn agent_key_template() -> Result<Public, tss_esapi::Error> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_sign_encrypt(true)
        .with_no_da(true)
        .build()?;
    PublicBuilder::new()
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
                .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
}

/// Refuses an Agent key that is not one [`agent_key_template`] makes: another type or curve, a
/// policy, or other attributes. Above all one without `noDA`, whose use could count toward the
/// lockout (`an_agent_key_without_no_da_is_refused`); one without `sensitiveDataOrigin` or
/// `fixedTPM`, whose secret could be known outside this TPM
/// (`an_agent_key_the_tpm_did_not_make_is_refused`); and a restricted one, which could never sign a
/// nonce (`a_restricted_agent_key_is_refused`). Only the `unique` field is left out: the TPM fills
/// it in.
fn check_agent_key_template(public: &Public) -> Result<(), TpmError> {
    let want = agent_key_template().map_err(failed)?;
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
            "the Agent key is not one this provider made".to_string(),
        )),
    }
}

/// A history key's blobs and the keyed hashes it made, in the order of the inputs.
pub type KeyAndMacs = (Blobs, Vec<[u8; AUTH_BYTES]>);

/// Where a history request stopped: at a wrong authorisation, or at anything else.
enum Step {
    /// The TPM refused the root key's authorisation: a wrong PIN.
    WrongAuth,
    /// Any other refusal.
    Tpm(TpmError),
}

impl From<tss_esapi::Error> for Step {
    fn from(error: tss_esapi::Error) -> Self {
        if is_wrong_auth(&error) {
            Self::WrongAuth
        } else {
            Self::Tpm(classify(error))
        }
    }
}

impl From<TpmError> for Step {
    fn from(error: TpmError) -> Self {
        Self::Tpm(error)
    }
}

/// Refuses a history key that is not one [`proof_template`] makes: another type, another scheme,
/// a policy, or other attributes. Above all one without `sensitiveDataOrigin`, whose secret was
/// chosen by whoever made it and not by the TPM, so its hashes could be made without the TPM; or
/// one without `fixedTPM`, which could have been brought from elsewhere
/// (`a_history_key_of_another_template_is_refused`). Only the `unique` field is left out: the TPM
/// fills it in.
fn check_history_template(public: &Public) -> Result<(), TpmError> {
    check_proof_key_template(public, "the history key is not one this provider made")
}

/// Refuses a keyed-hash key that is not one [`proof_template`] makes, with `refusal` as the text:
/// the check behind [`check_history_template`], and the check of the PIN-proof key K of an unlock
/// index. Only the `unique` field is left out: the TPM fills it in.
fn check_proof_key_template(public: &Public, refusal: &str) -> Result<(), TpmError> {
    let want = proof_template().map_err(failed)?;
    match (public, &want) {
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
            && parameters == want_parameters =>
        {
            Ok(())
        }
        _ => Err(TpmError::Failed(refusal.to_string())),
    }
}

/// Refuses a key that is not the key `enrol` makes: another type, other attributes (above
/// all one without dictionary-attack protection, `noDA`), other parameters, or a policy other than
/// none or `match_branch`, the digest of the match branch that [`Tpm::enrol_with_unlock`] gave
/// the key and recorded in its [`Unlock`]. Any other policy could be a second way into the key
/// that needs no PIN (`a_root_key_with_a_policy_of_another_shape_is_refused`). Anyone
/// with access to the TPM can make a child of the deterministic primary with an authorisation and
/// attributes of their choice; without this check such a key would load and verify, and its wrong
/// guesses would never lock (`a_key_with_no_da_is_refused`, review finding R-19, #361). Only the
/// `unique` field is left out: the TPM fills it in.
fn check_template(public: &Public, match_branch: Option<&[u8; 32]>) -> Result<(), TpmError> {
    let want = storage_template().map_err(failed)?;
    match (public, &want) {
        (
            Public::Rsa {
                object_attributes,
                name_hashing_algorithm,
                auth_policy,
                parameters,
                ..
            },
            Public::Rsa {
                object_attributes: want_attributes,
                name_hashing_algorithm: want_name,
                auth_policy: want_policy,
                parameters: want_parameters,
                ..
            },
        ) if object_attributes == want_attributes
            && name_hashing_algorithm == want_name
            && (auth_policy == want_policy
                || match_branch.is_some_and(|branch| auth_policy.value() == branch.as_slice()))
            && parameters == want_parameters =>
        {
            Ok(())
        }
        _ => Err(TpmError::Failed(
            "the key is not one this provider made".to_string(),
        )),
    }
}

/// An authorisation value for the TPM. The TSS library wipes its own copy when it is dropped.
fn auth_of(auth: &[u8; AUTH_BYTES]) -> Result<Auth, TpmError> {
    Auth::try_from(auth.to_vec()).map_err(failed)
}

/// The two blobs of a key, marshalled.
fn blobs_of(public: &Public, private: &Private) -> Result<Blobs, TpmError> {
    Ok(Blobs {
        public: public.marshall().map_err(failed)?,
        private: private.to_vec(),
    })
}

/// Whether the TPM refused the authorisation (a wrong PIN) and not something else.
fn is_wrong_auth(error: &tss_esapi::Error) -> bool {
    matches!(
        error,
        tss_esapi::Error::Tss2Error(rc)
            if matches!(rc.kind(), Some(Tss2ResponseCodeKind::AuthFail | Tss2ResponseCodeKind::BadAuth))
    )
}

/// A TPM stack error as a [`TpmError`]: lockout is told apart.
fn classify(error: tss_esapi::Error) -> TpmError {
    match &error {
        tss_esapi::Error::Tss2Error(rc) if rc.kind() == Some(Tss2ResponseCodeKind::Lockout) => {
            TpmError::Locked
        }
        _ => failed(error),
    }
}

/// Any error as [`TpmError::Failed`].
fn failed(error: impl std::fmt::Display + std::fmt::Debug) -> TpmError {
    // The stack's own text is "response code not recognized" for any code it has no name for, which
    // hides what the TPM said; the debug form carries the code.
    TpmError::Failed(format!("{error} ({error:?})"))
}

#[cfg(test)]
mod tests;
