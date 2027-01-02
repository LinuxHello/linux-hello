//! The user's unlock index U and the PIN-proof key K (ADR-0029, decisions 2 and 3).
//!
//! In plain words: U is one byte of storage inside the TPM that says "the PIN was entered since the
//! last reboot". The TPM empties it at every reboot (`clear_stclear`), keeps it through a suspend,
//! and lets it be written only through its own policy. That policy has two branches: the *pin*
//! branch, which needs a proof of the PIN, and the *lock* branch, which needs a signature by the
//! Agent's key A and will let the Agent write 0 when the session locks. This module makes U and K,
//! writes 1 with the PIN, writes 0 with A, which closes the window, and reads U. It also makes the
//! root key R with the *match* branch as its policy, `PolicyNV(U == 1)` and `PolicySigned(A)`, and
//! opens R through it: the way a fingerprint or face match reaches the user's keys, only while U
//! holds 1 (decision 1).
//!
//! The order of making follows from what names what. R's policy names U, and `PolicyNV` hashes U's
//! name, which changes once U is written, so U is made and written before R. U's policy names K
//! and A, never R. So enrolment makes K and U first, salting their sessions to the storage
//! primary because R does not exist yet, writes 1 with the PIN, and then makes R.
//!
//! Why K: a policy cannot name the root key R's password directly, so U's pin branch asks for the
//! password of K, a keyed-hash key whose password is the same stretched PIN (decision 3). A wrong
//! PIN is refused by the TPM there, and counts in the TPM's lockout like a wrong PIN for R: K is
//! not exempt from it (decision 5), so this module does not weaken P-14.
//!
//! C4 component: `tpmKeys` ([workspace.dsl](https://github.com/Eggkeep/eggkeep-architecture/blob/main/workspace.dsl))

use tss_esapi::attributes::{NvIndexAttributes, NvIndexAttributesBuilder};
use tss_esapi::constants::{CapabilityType, CommandCode, NvIndexType, SessionType};
use tss_esapi::handles::{
    AuthHandle, KeyHandle, NvIndexHandle, NvIndexTpmHandle, ObjectHandle, TpmHandle,
};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth, Provision};
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::interface_types::ArithmeticComparison;
use tss_esapi::structures::{
    CapabilityData, Digest, DigestList, HashScheme, MaxBuffer, MaxNvBuffer, Nonce, NvPublicBuilder,
    Private, Public, Signature, SignatureScheme, SymmetricDefinition,
};
use tss_esapi::traits::UnMarshall;
use tss_esapi::tss2_esys::TPMA_NV;

pub use crate::wire::Unlock;

use super::{
    auth_of, blobs_of, check_agent_key_template, check_proof_key_template, classify, failed,
    proof_template, root_template, Blobs, Step, Tpm, TpmError, AUTH_BYTES,
};

/// The first handle the unlock index may take. Assumption, not checked against the registry: the
/// range from here to [`LAST_INDEX`] is the owner's range of the TCG registry of reserved handles,
/// where an index of the machine's owner belongs.
const FIRST_INDEX: u32 = 0x0180_0000;

/// The last handle the unlock index may take; see [`FIRST_INDEX`].
const LAST_INDEX: u32 = 0x01BF_FFFF;

/// The attribute the TPM sets on an index once it has been written (`TPMA_NV_WRITTEN`).
const WRITTEN: TPMA_NV = 1 << 29;

impl Tpm {
    /// Makes the user's PIN-proof key K with the password `pin`, and the unlock index U whose policy
    /// lets K's password write it (the pin branch) and lets the Agent's key in `agent` write it once
    /// it has been written (the lock branch, [`Tpm::close_window`]). U takes the first free handle
    /// of the owner's range (`the_unlock_index_takes_a_free_handle`), so it cannot collide with
    /// another program's index, and is written once with `pin` before this returns, because R's
    /// match branch can only be worked out on a written index. The `Unlock` has no match branch:
    /// [`Tpm::enrol_with_unlock`] adds it.
    ///
    /// Every command that proves `pin` or `agent_auth` runs in a session salted to the storage
    /// primary, as [`Tpm::enrol`]'s does (ADR-0021, decision 3): this comes before the root key. The
    /// owner hierarchy is assumed to have an empty password, as on most Linux machines; if it has
    /// one, the definition is refused and this is an `Err`.
    ///
    /// # Errors
    ///
    /// [`TpmError`] when the TPM refuses, when `agent` is not a key of the Agent's template, when no
    /// handle of the range is free, or when `pin` did not write U. An index that was defined
    /// before the failure is removed again.
    pub fn make_unlock(
        &mut self,
        pin: &[u8; AUTH_BYTES],
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<Unlock, TpmError> {
        let agent_public = Public::unmarshall(&agent.public).map_err(failed)?;
        check_agent_key_template(&agent_public)?;
        let agent_private = Private::try_from(agent.private.clone()).map_err(failed)?;
        self.with_primary(|tpm, primary| {
            let unlock =
                tpm.make_unlock_under(primary, pin, agent_public, agent_private, agent_auth)?;
            match tpm.write_pin_salted(primary, &unlock, pin) {
                Ok(true) => Ok(unlock),
                outcome => {
                    tpm.undefine(unlock.index);
                    match outcome {
                        Err(error) => Err(error),
                        _ => Err(TpmError::Failed(
                            "the PIN that made the unlock index did not write it".to_string(),
                        )),
                    }
                }
            }
        })
    }

    /// Writes 1 to the unlock index of `unlock` with the PIN: in a policy session, the pin branch
    /// (`PolicyCommandCode(NV_Write)`, then `PolicySecret` with K's password `pin`, in a session
    /// salted to the root key of `root`), then `PolicyOR` of the two branches, then `NV_Write`
    /// authorised by U itself. A wrong `pin` is `Ok(false)`, writes nothing, and counts in the
    /// TPM's lockout (`a_wrong_pin_does_not_write_the_unlock_index_and_counts`). This needs the
    /// PIN after every reboot (invariant 1, `a_reboot_leaves_the_unlock_index_unwritten`).
    ///
    /// # Errors
    ///
    /// [`TpmError::Locked`] in lockout; [`TpmError::Failed`] for an index that is not the one
    /// `unlock` describes, a key that is not a PIN-proof key, or any other refusal. None of these is
    /// a wrong PIN.
    pub fn open_window(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        pin: &[u8; AUTH_BYTES],
    ) -> Result<bool, TpmError> {
        let r = self.load_root(root, Some(unlock))?;
        let outcome = self.write_pin_salted(r, unlock, pin);
        let _ = self.context.flush_context(r.into());
        outcome
    }

    /// Writes 1 to U with the PIN, proving it in sessions salted to the key loaded at `salt`: the
    /// root key for [`Tpm::open_window`], the storage primary while [`Tpm::make_unlock`] runs.
    fn write_pin_salted(
        &mut self,
        salt: KeyHandle,
        unlock: &Unlock,
        pin: &[u8; AUTH_BYTES],
    ) -> Result<bool, TpmError> {
        let k_public = Public::unmarshall(&unlock.key.public).map_err(failed)?;
        check_proof_key_template(&k_public, "the PIN-proof key is not one this provider made")?;
        let k_private = Private::try_from(unlock.key.private.clone()).map_err(failed)?;
        let index = self.open_index(unlock.index)?;
        let outcome = self
            .check_index(index, unlock)
            .and_then(|_| self.write_with_pin(index, salt, unlock, k_public, k_private, pin));
        self.close_index(index);
        outcome
    }

    /// Removes the unlock index of `unlock` from the TPM, when its user starts over or its record could
    /// not be kept: nothing else ever removes it, and the TPM has room for a few only
    /// (`a_forgotten_unlock_index_is_gone_from_the_tpm`). An index that is not there is `Ok`. Needs no
    /// PIN, as a reset has none; the keys that the index guards are not touched.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] for a handle outside the range the provider takes them from, and for an
    /// index that is not the one `unlock` describes, which then stays
    /// (`an_index_that_is_not_the_users_unlock_index_is_never_removed`); [`TpmError`] when the TPM
    /// refuses.
    pub fn forget_unlock(&mut self, unlock: &Unlock) -> Result<(), TpmError> {
        if !(FIRST_INDEX..=LAST_INDEX).contains(&unlock.index) {
            return Err(TpmError::Failed(
                "the unlock index is outside the range of this provider".to_string(),
            ));
        }
        if !self.index_is_there(unlock.index)? {
            return Ok(());
        }
        let index = self.open_index(unlock.index)?;
        let checked = self.check_index(index, unlock);
        self.close_index(index);
        checked?;
        self.remove_index(unlock.index)
    }

    /// The value of the unlock index of `unlock`: `None` while it has not been written since the
    /// last reboot, `Some(1)` once the PIN wrote it. Reading needs no PIN and counts nothing.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when there is no index at the handle, or the index there is not of the
    /// shape [`Tpm::make_unlock`] makes: other attributes (above all `authWrite`, which would let
    /// anyone write it with an empty password), another size, or another policy
    /// (`an_unlock_index_of_another_shape_is_refused`). Fail closed: never "written" for such an
    /// index.
    pub fn window(&mut self, unlock: &Unlock) -> Result<Option<u8>, TpmError> {
        let index = self.open_index(unlock.index)?;
        let outcome = self.window_at(index, unlock);
        self.close_index(index);
        outcome
    }

    /// Enrols a user with the match branch (ADR-0029, decision 1): makes K and U with
    /// [`Tpm::make_unlock`], which writes 1 to U with `pin`, then the root key R, whose password is
    /// `pin` and whose policy is the match branch, `PolicyNV(U == 1)` and `PolicySigned(A)` with
    /// the Agent's key in `agent`. Returns R's blobs and the `Unlock`, which records the match
    /// branch's digest. R's sessions are salted to the storage primary, as [`Tpm::enrol`]'s are.
    ///
    /// # Errors
    ///
    /// As [`Tpm::make_unlock`]. When R cannot be made, U is removed again.
    pub fn enrol_with_unlock(
        &mut self,
        pin: &[u8; AUTH_BYTES],
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<(Blobs, Unlock), TpmError> {
        let mut unlock = self.make_unlock(pin, agent, agent_auth)?;
        match self.make_root_with_match(&unlock, agent, agent_auth, pin) {
            Ok((root, branch)) => {
                unlock.match_branch = Some(branch);
                Ok((root, unlock))
            }
            Err(error) => {
                self.undefine(unlock.index);
                Err(error)
            }
        }
    }

    /// Changes the PIN of a user enrolled with an unlock index: the password of the root key R
    /// and of the PIN-proof key K, from `old` to `new`, without making new keys (#514). K must
    /// change with R: U's pin branch asks for K's password, so without it the window would open
    /// with the old PIN after the next reboot and not with the new one
    /// (`a_pin_change_moves_the_window_to_the_new_pin`). A password change keeps a key's name, and
    /// U's policy names K by its name, so U and its policy stay as they are. R's policy, the match
    /// branch, stays too. Returns R's new blobs and the `Unlock` with K's new private blob; the old
    /// blobs still open with the old PIN, as with [`Tpm::change_auth`].
    ///
    /// Both new values are sent in sessions salted to R as the record names it, so a device that
    /// answers in the TPM's place cannot read them
    /// (`a_change_of_both_keys_salts_every_session_to_the_key_the_record_names`, R-25).
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] with a wrong `old` (which counts in the TPM's lockout) or any other
    /// refusal; [`TpmError::Locked`] in lockout. When R changed but K did not, this is an error
    /// too, and the caller keeps its old record, whose R still opens with the old PIN.
    pub fn change_pin(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        old: &[u8; AUTH_BYTES],
        new: &[u8; AUTH_BYTES],
    ) -> Result<(Blobs, Unlock), TpmError> {
        let k_public = Public::unmarshall(&unlock.key.public).map_err(failed)?;
        check_proof_key_template(&k_public, "the PIN-proof key is not one this provider made")?;
        let k_private = Private::try_from(unlock.key.private.clone()).map_err(failed)?;
        let new_root = self.change_auth_bound(root, old, new, Some(unlock))?;
        let old = auth_of(old)?;
        let new = auth_of(new)?;
        // K is a keyed-hash key, which cannot receive a salt, so the session is salted to R as the
        // record names it, and not to the storage primary, which is whatever the TPM answered. R is
        // unloaded before K is loaded: the session does not need it any more, and a TPM may have
        // room for only three keys.
        let r = self.load_root(&new_root, Some(unlock))?;
        let session = self.encrypted_session(r);
        let _ = self.context.flush_context(r.into());
        let session = session?;
        let k = match self.load_under_primary(k_public.clone(), k_private) {
            Ok(k) => k,
            Err(error) => {
                self.end(session);
                return Err(error);
            }
        };
        let changed = self.with_primary(|tpm, primary| {
            tpm.context
                .tr_set_auth(k.into(), old)
                .and_then(|()| {
                    tpm.context.execute_with_session(Some(session), |c| {
                        c.object_change_auth(k.into(), primary.into(), new)
                    })
                })
                .map_err(classify)
        });
        self.end(session);
        let _ = self.context.flush_context(k.into());
        let mut changed_unlock = unlock.clone();
        changed_unlock.key = blobs_of(&k_public, &changed?)?;
        Ok((new_root, changed_unlock))
    }

    /// Opens the root key of `root` through its match branch, as a fingerprint or face match does:
    /// in a policy session, `PolicyNV(U == 1)`, then `PolicySigned` with A over this session's own
    /// TPM nonce, then a throwaway child of R made with that session, as [`Tpm::verify`] proves a
    /// PIN. `Ok(true)` when the TPM let the session use R.
    ///
    /// The TPM opens R this way only while U holds 1: after the PIN wrote it, until the lock
    /// branch writes 0 or the machine restarts (P-06,
    /// `the_match_branch_opens_the_root_key_while_the_window_is_open`,
    /// `the_match_branch_does_not_open_the_root_key_after_the_lock`,
    /// `the_match_branch_does_not_open_the_root_key_after_a_reboot`). When U does not hold 1 this
    /// is `Ok(false)` and nothing is sent. Each approval opens R once
    /// (`a_signature_over_an_old_nonce_does_not_open_the_root_key`), and only A's signature fits R's
    /// policy (`another_keys_signature_does_not_open_the_root_key`). Nothing here counts in the
    /// TPM's lockout: A and U are exempt, and no password of R is tried.
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when `unlock` records no match branch (a PIN-only root key,
    /// `a_root_key_without_the_match_branch_stays_pin_only`), when R's policy is not that branch,
    /// when `agent` is not a key of the Agent's template, when the index is not the one `unlock`
    /// describes (`a_redefined_unlock_index_does_not_open_the_root_key`), or when the TPM refuses.
    pub fn open_by_match(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<bool, TpmError> {
        if unlock.match_branch.is_none() {
            return Err(TpmError::Failed(
                "this root key has no match branch".to_string(),
            ));
        }
        let agent_public = Public::unmarshall(&agent.public).map_err(failed)?;
        check_agent_key_template(&agent_public)?;
        let agent_private = Private::try_from(agent.private.clone()).map_err(failed)?;
        if self.window(unlock)? != Some(1) {
            return Ok(false);
        }
        let r = self.load_root(root, Some(unlock))?;
        let a = match self.load_under_primary(agent_public, agent_private) {
            Ok(a) => a,
            Err(error) => {
                let _ = self.context.flush_context(r.into());
                return Err(error);
            }
        };
        let outcome = match self.open_index(unlock.index) {
            Ok(index) => {
                let used = self.use_by_match(index, r, a, agent_auth);
                self.close_index(index);
                used
            }
            Err(error) => {
                let _ = self.context.flush_context(a.into());
                Err(error)
            }
        };
        let _ = self.context.flush_context(r.into());
        outcome.map(|()| true)
    }

    /// The policy session of [`Tpm::open_by_match`], with R at `r`, A at `a` and U open at
    /// `index`: the match branch with A's signature over this session's nonce, then a throwaway
    /// child of R made with the session. A is unloaded here, before the child is made: `Create`
    /// needs a free object slot, and a TPM may have as few as three (swtpm has).
    fn use_by_match(
        &mut self,
        index: NvIndexHandle,
        r: KeyHandle,
        a: KeyHandle,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<(), TpmError> {
        let policy = self.policy_session(SessionType::Policy)?;
        let used = self
            .context
            .tr_sess_get_nonce_tpm(policy.into())
            .map_err(classify)
            .and_then(|nonce| {
                let signature = self.sign_policy(r, a, agent_auth, &nonce)?;
                self.match_steps(policy, index, r, a, nonce, signature)
            });
        let _ = self.context.flush_context(a.into());
        let used = used.and_then(|()| {
            self.context
                .execute_with_session(Some(policy.into()), |c| {
                    c.create(r, proof_template()?, None, None, None, None)
                })
                .map(|_| ())
                .map_err(classify)
        });
        self.end(policy.into());
        used
    }

    /// The steps of R's match branch in `session`, a trial or a real policy session:
    /// `PolicyNV(U == 1)` on U open at `index`, then `PolicySigned` with A at `a`, `nonce` and A's
    /// `signature`, sent in a session salted to the key at `salt`. U is read for `PolicyNV` with
    /// its own empty password (`authRead`); nothing secret crosses.
    pub(super) fn match_steps(
        &mut self,
        session: PolicySession,
        index: NvIndexHandle,
        salt: KeyHandle,
        a: KeyHandle,
        nonce: Nonce,
        signature: Signature,
    ) -> Result<(), TpmError> {
        self.window_step(session, index)?;
        self.policy_signed_by(session, salt, a, nonce, signature)
    }

    /// `PolicyNV(U == 1)` in `session`, on U open at `index`: refused while the window is closed.
    pub(super) fn window_step(
        &mut self,
        session: PolicySession,
        index: NvIndexHandle,
    ) -> Result<(), TpmError> {
        let one = Digest::try_from(vec![1_u8]).map_err(failed)?;
        self.context
            .execute_with_session(Some(AuthSession::Password), |c| {
                c.policy_nv(
                    session,
                    NvAuth::NvIndex(index),
                    index,
                    one,
                    0,
                    ArithmeticComparison::Eq,
                )
            })
            .map_err(classify)
            .map(|_| ())
    }

    /// [`Tpm::enrol_with_unlock`] once U is made and written: works out the match branch's digest
    /// in a trial session and makes R under the primary with it as its policy and `pin` as its
    /// password. Returns R's blobs and the digest.
    fn make_root_with_match(
        &mut self,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
        pin: &[u8; AUTH_BYTES],
    ) -> Result<(Blobs, [u8; 32]), TpmError> {
        let agent_public = Public::unmarshall(&agent.public).map_err(failed)?;
        let agent_private = Private::try_from(agent.private.clone()).map_err(failed)?;
        let auth = auth_of(pin)?;
        self.with_primary(|tpm, primary| {
            let a = tpm.load_under_primary(agent_public, agent_private)?;
            let branch = tpm.match_branch(unlock, primary, a, agent_auth);
            let _ = tpm.context.flush_context(a.into());
            let branch = branch?;
            let session = tpm.encrypted_session(primary)?;
            let created = tpm.context.execute_with_session(Some(session), |c| {
                let template = root_template(Digest::try_from(branch.to_vec())?)?;
                c.create(primary, template, Some(auth), None, None, None)
            });
            tpm.end(session);
            let created = created.map_err(classify)?;
            Ok((blobs_of(&created.out_public, &created.out_private)?, branch))
        })
    }

    /// The digest of R's match branch, from a trial session on the written U of `unlock`, with A
    /// at `a` signing an empty nonce as for the lock branch ([`Tpm::lock_branch`]): `PolicySigned`
    /// does not hash the nonce into the digest.
    fn match_branch(
        &mut self,
        unlock: &Unlock,
        salt: KeyHandle,
        a: KeyHandle,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<[u8; 32], TpmError> {
        let signature = self.sign_policy(salt, a, agent_auth, &Nonce::default())?;
        let index = self.open_index(unlock.index)?;
        let trial = match self.policy_session(SessionType::Trial) {
            Ok(trial) => trial,
            Err(error) => {
                self.close_index(index);
                return Err(error);
            }
        };
        let digest = self
            .match_steps(trial, index, salt, a, Nonce::default(), signature)
            .and_then(|()| self.context.policy_get_digest(trial).map_err(classify));
        self.end(trial.into());
        self.close_index(index);
        digest_bytes(&digest?)
    }

    /// Closes the unlock window of `unlock`: writes 0 to U through its lock branch, which the
    /// Agent calls when the session locks, when the user logs out and before the machine suspends
    /// (ADR-0029, decisions 2 and 6; P-15, `closing_the_window_writes_zero_to_the_unlock_index`).
    ///
    /// In a policy session: `PolicyCommandCode(NV_Write)`, `PolicyNvWritten(yes)`, then
    /// `PolicySigned` with the Agent's key A from `agent`, whose password is `agent_auth`, over the
    /// SHA-256 of this session's own TPM nonce and an absent expiry. The TPM makes a new nonce for
    /// every session, so A's approval writes once and cannot be used again
    /// (`a_signature_over_an_old_nonce_does_not_close_the_window`), and only A's signature fits U's
    /// policy (`another_keys_signature_does_not_close_the_window`). A's password is proved in a
    /// session salted to the root key of `root` (ADR-0021, decision 3).
    ///
    /// `Ok(false)` when U has not been written since the last reboot: the window is closed already,
    /// and the TPM would refuse the lock branch there (`PolicyNvWritten`), so nothing is sent
    /// (`closing_an_unwritten_window_writes_nothing`). `Ok(true)` once 0 is written. Afterwards
    /// the PIN opens the window again (`the_pin_opens_the_window_again_after_it_was_closed`), or a match
    /// with [`Tpm::open_window_by_match`].
    ///
    /// # Errors
    ///
    /// [`TpmError::Failed`] when `agent` is not a key of the Agent's template, when the index is
    /// not the one `unlock` describes, when `agent_auth` is not A's password, or for any other
    /// refusal. The window is then still open: the caller must treat it as open, not as closed.
    pub fn close_window(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<bool, TpmError> {
        self.write_window(root, unlock, agent, agent_auth, 0)
    }

    /// Opens the unlock window after a fingerprint or face match at the login or lock screen (ADR-0029,
    /// amendment of 2026-12-28): writes 1 to U through the same branch of its policy as
    /// [`Tpm::close_window`]. The TPM allows that only while U has been written since the last start,
    /// and only the PIN can write it first, so after a start no match opens the window
    /// (`a_match_opens_no_window_before_the_pin`).
    ///
    /// `Ok(true)` once 1 is written; `Ok(false)` when the PIN was not typed since the last start, and
    /// nothing is written.
    ///
    /// # Errors
    ///
    /// As [`Tpm::close_window`]. The window is then as it was.
    pub fn open_window_by_match(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<bool, TpmError> {
        self.write_window(root, unlock, agent, agent_auth, 1)
    }

    /// The work of [`Tpm::close_window`] and [`Tpm::open_window_by_match`]: writes `value` to U with
    /// A's signature, or nothing when U was not written since the last start (`Ok(false)`).
    fn write_window(
        &mut self,
        root: &Blobs,
        unlock: &Unlock,
        agent: &Blobs,
        agent_auth: &[u8; AUTH_BYTES],
        value: u8,
    ) -> Result<bool, TpmError> {
        let agent_public = Public::unmarshall(&agent.public).map_err(failed)?;
        check_agent_key_template(&agent_public)?;
        let agent_private = Private::try_from(agent.private.clone()).map_err(failed)?;
        let index = self.open_index(unlock.index)?;
        let outcome = self.check_index(index, unlock).and_then(|written| {
            if written {
                let agent = (agent_public, agent_private);
                self.write_with_agent(index, root, unlock, agent, agent_auth, value)
                    .map(|()| true)
            } else {
                Ok(false)
            }
        });
        self.close_index(index);
        outcome
    }

    /// [`Tpm::write_window`] once U is open at `index`, checked and written: loads R and A, and
    /// writes `value` through the lock branch.
    fn write_with_agent(
        &mut self,
        index: NvIndexHandle,
        root: &Blobs,
        unlock: &Unlock,
        (agent_public, agent_private): (Public, Private),
        agent_auth: &[u8; AUTH_BYTES],
        value: u8,
    ) -> Result<(), TpmError> {
        let r = self.load_root(root, Some(unlock))?;
        let a = match self.load_under_primary(agent_public, agent_private) {
            Ok(a) => a,
            Err(error) => {
                let _ = self.context.flush_context(r.into());
                return Err(error);
            }
        };
        let outcome = self.write_value(index, (r, a), unlock, agent_auth, value);
        let _ = self.context.flush_context(a.into());
        let _ = self.context.flush_context(r.into());
        outcome
    }

    /// The policy session and the write of [`Tpm::write_with_agent`]: the lock branch with A's
    /// signature over this session's TPM nonce, `PolicyOR` of both branches, and `NV_Write` of `value`.
    fn write_value(
        &mut self,
        index: NvIndexHandle,
        (r, a): (KeyHandle, KeyHandle),
        unlock: &Unlock,
        agent_auth: &[u8; AUTH_BYTES],
        value: u8,
    ) -> Result<(), TpmError> {
        // One salted session for both commands that need one: each more costs a hardware TPM about a
        // second, and a suspend waits only a few (`closing_the_window_opens_one_salted_session`).
        let salted = self.encrypted_session(r)?;
        let policy = match self.policy_session(SessionType::Policy) {
            Ok(policy) => policy,
            Err(error) => {
                self.end(salted);
                return Err(error);
            }
        };
        let written = self
            .context
            .tr_sess_get_nonce_tpm(policy.into())
            .map_err(classify)
            .and_then(|nonce| {
                let signature = self.sign_policy_in(salted, a, agent_auth, &nonce)?;
                self.lock_steps(policy)?;
                self.policy_signed_in(salted, policy, a, nonce, signature)
            })
            .and_then(|()| self.either_branch(policy, unlock))
            .and_then(|()| {
                let value = MaxNvBuffer::try_from(vec![value]).map_err(failed)?;
                self.context
                    .execute_with_session(Some(policy.into()), |c| {
                        c.nv_write(NvAuth::NvIndex(index), index, value, 0)
                    })
                    .map_err(classify)
            });
        self.end(policy.into());
        self.end(salted);
        written
    }

    /// [`Tpm::make_unlock`] once the root key is loaded at `r`: makes K, works out the two branch
    /// digests and U's policy, and defines U.
    fn make_unlock_under(
        &mut self,
        r: KeyHandle,
        pin: &[u8; AUTH_BYTES],
        agent_public: Public,
        agent_private: Private,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<Unlock, TpmError> {
        let pin_auth = auth_of(pin)?;
        let created = self.with_primary(|tpm, primary| {
            let session = tpm.encrypted_session(r)?;
            let created = tpm.context.execute_with_session(Some(session), |c| {
                c.create(primary, proof_template()?, Some(pin_auth), None, None, None)
            });
            tpm.end(session);
            created.map_err(classify)
        })?;
        let key = blobs_of(&created.out_public, &created.out_private)?;

        let k = self.load_under_primary(created.out_public, created.out_private)?;
        let pin_branch = self.pin_branch(r, k, pin);
        let _ = self.context.flush_context(k.into());
        let pin_branch = digest_bytes(&pin_branch.map_err(step_error)?)?;

        let a = self.load_under_primary(agent_public, agent_private)?;
        let lock_branch = self.lock_branch(r, a, agent_auth);
        let _ = self.context.flush_context(a.into());
        let lock_branch = digest_bytes(&lock_branch?)?;

        let index = self.free_index()?;
        let unlock = Unlock {
            key,
            index,
            pin_branch,
            lock_branch,
            match_branch: None,
        };
        let policy = self.unlock_policy(&unlock)?;
        let public = NvPublicBuilder::new()
            .with_nv_index(NvIndexTpmHandle::new(index).map_err(failed)?)
            .with_index_name_algorithm(HashingAlgorithm::Sha256)
            .with_index_attributes(unlock_attributes()?)
            .with_index_auth_policy(policy)
            .with_data_area_size(1)
            .build()
            .map_err(failed)?;
        // The owner's password is assumed empty, and nothing secret is sent, so a password session
        // with the empty value serves.
        let defined = self
            .context
            .execute_with_session(Some(AuthSession::Password), |c| {
                c.nv_define_space(Provision::Owner, None, public)
            })
            .map_err(classify)?;
        let mut defined = ObjectHandle::from(defined);
        let _ = self.context.tr_close(&mut defined);
        Ok(unlock)
    }

    /// The digest of the pin branch, from a trial session: the same steps the real write makes
    /// ([`Tpm::prove_pin`]), so the two cannot drift apart.
    fn pin_branch(
        &mut self,
        r: KeyHandle,
        k: KeyHandle,
        pin: &[u8; AUTH_BYTES],
    ) -> Result<Digest, Step> {
        let trial = self.policy_session(SessionType::Trial)?;
        let digest = self
            .prove_pin(trial, r, k, pin)
            .and_then(|()| Ok(self.context.policy_get_digest(trial)?));
        self.end(trial.into());
        digest
    }

    /// The digest of the lock branch, from a trial session: `PolicyCommandCode(NV_Write)`,
    /// `PolicyNvWritten(yes)` and `PolicySigned` with the Agent's key loaded at `a`.
    ///
    /// The signature is a real one, by A, over what `PolicySigned` asks to be signed when the
    /// nonce, the cpHash and the policyRef are empty and there is no expiry: the SHA-256 of the
    /// four zero bytes of the expiry. So it holds whether or not the TPM checks a signature in a
    /// trial session. (swtpm 0.10.1 does not check it; a hardware TPM is not tested yet, #136.)
    fn lock_branch(
        &mut self,
        r: KeyHandle,
        a: KeyHandle,
        agent_auth: &[u8; AUTH_BYTES],
    ) -> Result<Digest, TpmError> {
        let signature = self.sign_policy(r, a, agent_auth, &Nonce::default())?;
        let trial = self.policy_session(SessionType::Trial)?;
        let digest = self
            .signed_steps(trial, r, a, Nonce::default(), signature)
            .and_then(|()| self.context.policy_get_digest(trial).map_err(classify));
        self.end(trial.into());
        digest
    }

    /// The steps of the lock branch in `session`, a trial or a real policy session:
    /// `PolicyCommandCode(NV_Write)`, `PolicyNvWritten(yes)` and `PolicySigned` with A at `a`,
    /// `nonce` and A's `signature` over it. The digest does not depend on `nonce`: `PolicySigned`
    /// adds only A's name and the empty policyRef to it, so the digest made in a trial session with
    /// an empty nonce is the one a real session with its TPM nonce reaches.
    ///
    /// `PolicySigned` needs no authorisation, but tss-esapi 7.7.0 refuses to send it without a
    /// first session (`MissingAuthSession`). A session that authorises nothing must encrypt
    /// something, or the TPM refuses it, so it gets the session salted to the root key at `r`,
    /// which encrypts the (empty) nonce on the way in and the timeout on the way out.
    fn signed_steps(
        &mut self,
        session: PolicySession,
        r: KeyHandle,
        a: KeyHandle,
        nonce: Nonce,
        signature: Signature,
    ) -> Result<(), TpmError> {
        self.lock_steps(session)?;
        self.policy_signed_by(session, r, a, nonce, signature)
    }

    /// The steps of the lock branch before the signature, for the trial and the real session alike.
    fn lock_steps(&mut self, session: PolicySession) -> Result<(), TpmError> {
        self.context
            .policy_command_code(session, CommandCode::NvWrite)
            .map_err(classify)?;
        self.context
            .policy_nv_written(session, true)
            .map_err(classify)
    }

    /// `PolicySigned` in `session` with A at `a`, `nonce` and A's `signature` over it, sent in a
    /// session salted to the key at `r`.
    fn policy_signed_by(
        &mut self,
        session: PolicySession,
        r: KeyHandle,
        a: KeyHandle,
        nonce: Nonce,
        signature: Signature,
    ) -> Result<(), TpmError> {
        let salted = self.encrypted_session(r)?;
        let signed = self.policy_signed_in(salted, session, a, nonce, signature);
        self.end(salted);
        signed
    }

    /// `PolicySigned` as [`Self::policy_signed_by`] sends it, in the salted session `salted` that the
    /// caller made and ends.
    pub(super) fn policy_signed_in(
        &mut self,
        salted: AuthSession,
        session: PolicySession,
        a: KeyHandle,
        nonce: Nonce,
        signature: Signature,
    ) -> Result<(), TpmError> {
        self.encrypt(salted, true, true).map_err(failed)?;
        let signed = self.context.execute_with_session(Some(salted), |c| {
            c.policy_signed(
                session,
                a.into(),
                nonce,
                Digest::default(),
                Nonce::default(),
                None,
                signature,
            )
        });
        signed.map_err(classify).map(|_| ())
    }

    /// A's signature over the SHA-256 of `nonce` followed by the four zero bytes of an absent
    /// expiry: what `PolicySigned` checks with that nonce and an empty cpHash and policyRef. An
    /// empty `nonce` serves for the trial session that works out the lock branch's digest. The hash is made by the TPM
    /// in the null hierarchy, whose ticket is the one an unrestricted key signs with. A's password
    /// is proved in a session salted to the root key at `r`.
    pub(super) fn sign_policy(
        &mut self,
        r: KeyHandle,
        a: KeyHandle,
        agent_auth: &[u8; AUTH_BYTES],
        nonce: &Nonce,
    ) -> Result<Signature, TpmError> {
        let session = self.encrypted_session(r)?;
        let signed = self.sign_policy_in(session, a, agent_auth, nonce);
        self.end(session);
        signed
    }

    /// The signature of [`Self::sign_policy`], in the salted session `session` that the caller made and
    /// ends. The TPM chooses a new nonce for every command of a session, so one session protects an
    /// operation of many commands as well as one each would, and each one more costs a hardware TPM
    /// about a second, for the RSA key that opens its salt.
    pub(super) fn sign_policy_in(
        &mut self,
        session: AuthSession,
        a: KeyHandle,
        agent_auth: &[u8; AUTH_BYTES],
        nonce: &Nonce,
    ) -> Result<Signature, TpmError> {
        let mut signed = nonce.value().to_vec();
        signed.extend_from_slice(&[0_u8; 4]);
        let (digest, ticket) = self
            .context
            .execute_without_session(|c| {
                c.hash(
                    MaxBuffer::try_from(signed)?,
                    HashingAlgorithm::Sha256,
                    Hierarchy::Null,
                )
            })
            .map_err(classify)?;
        self.context
            .tr_set_auth(a.into(), auth_of(agent_auth)?)
            .map_err(failed)?;
        // Sign answers with a signature, which is not a sized buffer, so its answer cannot be
        // encrypted; the command's first parameter, the digest, still is.
        self.encrypt(session, true, false).map_err(failed)?;
        let signed = self.context.execute_with_session(Some(session), |c| {
            c.sign(
                a,
                digest,
                SignatureScheme::EcDsa {
                    hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
                },
                ticket,
            )
        });
        signed.map_err(classify)
    }

    /// The policy of U: `PolicyOR` of the two branch digests of `unlock`, from a trial session.
    fn unlock_policy(&mut self, unlock: &Unlock) -> Result<Digest, TpmError> {
        let trial = self.policy_session(SessionType::Trial)?;
        let digest = self
            .either_branch(trial, unlock)
            .and_then(|()| self.context.policy_get_digest(trial).map_err(classify));
        self.end(trial.into());
        digest
    }

    /// `PolicyOR` of the two branch digests of `unlock` in `session`.
    fn either_branch(&mut self, session: PolicySession, unlock: &Unlock) -> Result<(), TpmError> {
        let mut branches = DigestList::new();
        for branch in [unlock.pin_branch, unlock.lock_branch] {
            branches
                .add(Digest::try_from(branch.to_vec()).map_err(failed)?)
                .map_err(failed)?;
        }
        self.context.policy_or(session, branches).map_err(classify)
    }

    /// The pin branch in `session`: `PolicyCommandCode(NV_Write)`, then `PolicySecret` with K
    /// loaded at `k` and its password `pin`, proved in a session salted to the root key at `r`,
    /// with an empty nonce, cpHash and policyRef and no expiry. A wrong `pin` is
    /// [`Step::WrongAuth`].
    fn prove_pin(
        &mut self,
        session: PolicySession,
        r: KeyHandle,
        k: KeyHandle,
        pin: &[u8; AUTH_BYTES],
    ) -> Result<(), Step> {
        self.context
            .policy_command_code(session, CommandCode::NvWrite)?;
        self.context.tr_set_auth(k.into(), auth_of(pin)?)?;
        let salted = self.encrypted_session(r)?;
        let proved = self.context.execute_with_session(Some(salted), |c| {
            c.policy_secret(
                session,
                AuthHandle::from(ObjectHandle::from(k)),
                Nonce::default(),
                Digest::default(),
                Nonce::default(),
                None,
            )
        });
        self.end(salted);
        proved?;
        Ok(())
    }

    /// [`Tpm::open_window`] once U is open at `index` and checked: loads R and K, proves the PIN
    /// in a policy session, and writes 1.
    fn write_with_pin(
        &mut self,
        index: NvIndexHandle,
        salt: KeyHandle,
        unlock: &Unlock,
        k_public: Public,
        k_private: Private,
        pin: &[u8; AUTH_BYTES],
    ) -> Result<bool, TpmError> {
        let k = self.load_under_primary(k_public, k_private)?;
        let outcome = self.write_one(index, salt, k, unlock, pin);
        let _ = self.context.flush_context(k.into());
        match outcome {
            Ok(()) => Ok(true),
            Err(Step::WrongAuth) => Ok(false),
            Err(Step::Tpm(error)) => Err(error),
        }
    }

    /// The policy session and the write of [`Tpm::write_with_pin`].
    fn write_one(
        &mut self,
        index: NvIndexHandle,
        r: KeyHandle,
        k: KeyHandle,
        unlock: &Unlock,
        pin: &[u8; AUTH_BYTES],
    ) -> Result<(), Step> {
        let policy = self.policy_session(SessionType::Policy)?;
        let written = self
            .prove_pin(policy, r, k, pin)
            .and_then(|()| Ok(self.either_branch(policy, unlock)?))
            .and_then(|()| {
                let one = MaxNvBuffer::try_from(vec![1_u8]).map_err(failed)?;
                self.context
                    .execute_with_session(Some(policy.into()), |c| {
                        c.nv_write(NvAuth::NvIndex(index), index, one, 0)
                    })
                    .map_err(Step::from)
            });
        self.end(policy.into());
        written
    }

    /// [`Tpm::window`] once U is open at `index`.
    fn window_at(&mut self, index: NvIndexHandle, unlock: &Unlock) -> Result<Option<u8>, TpmError> {
        if !self.check_index(index, unlock)? {
            return Ok(None);
        }
        // U is read with its own empty password (`authRead`); nothing secret crosses.
        let data = self
            .context
            .execute_with_session(Some(AuthSession::Password), |c| {
                c.nv_read(NvAuth::NvIndex(index), index, 1, 0)
            })
            .map_err(classify)?;
        match data.as_slice() {
            [value] => Ok(Some(*value)),
            _ => Err(TpmError::Failed(
                "the unlock index gave a value of another length".to_string(),
            )),
        }
    }

    /// Refuses an index at `index` that is not U as `unlock` describes it: its attributes, apart
    /// from `written`, must be exactly [`unlock_attributes`], its size one byte, its name hash
    /// SHA-256 and its policy the `PolicyOR` of `unlock`'s two branches. Returns whether it has been
    /// written.
    fn check_index(&mut self, index: NvIndexHandle, unlock: &Unlock) -> Result<bool, TpmError> {
        let (public, _) = self
            .context
            .execute_without_session(|c| c.nv_read_public(index))
            .map_err(classify)?;
        let want_policy = self.unlock_policy(unlock)?;
        let have = TPMA_NV::try_from(public.attributes()).map_err(failed)?;
        let want = TPMA_NV::try_from(unlock_attributes()?).map_err(failed)?;
        if have & !WRITTEN != want
            || public.data_size() != 1
            || public.name_algorithm() != HashingAlgorithm::Sha256
            || public.authorization_policy() != &want_policy
            || u32::from(public.nv_index()) != unlock.index
        {
            return Err(TpmError::Failed(
                "the unlock index is not one this provider made".to_string(),
            ));
        }
        Ok(have & WRITTEN != 0)
    }

    /// The first handle from [`FIRST_INDEX`] to [`LAST_INDEX`] at which no index is defined.
    fn free_index(&mut self) -> Result<u32, TpmError> {
        let mut candidate = FIRST_INDEX;
        loop {
            let (data, more) = self
                .context
                .execute_without_session(|c| {
                    c.get_capability(CapabilityType::Handles, candidate, 64)
                })
                .map_err(classify)?;
            let CapabilityData::Handles(handles) = data else {
                return Err(TpmError::Failed(
                    "the TPM answered with another kind of data".to_string(),
                ));
            };
            let mut handles: Vec<u32> = handles.into_inner().into_iter().map(u32::from).collect();
            handles.sort_unstable();
            for handle in &handles {
                if *handle == candidate {
                    candidate += 1;
                } else if *handle > candidate {
                    break;
                }
            }
            if candidate > LAST_INDEX {
                return Err(TpmError::Failed(
                    "no handle of the owner's range is free for the unlock index".to_string(),
                ));
            }
            // Another page is needed only when this one ended on a taken run up to the candidate.
            if !more || handles.last().is_none_or(|last| *last + 1 != candidate) {
                return Ok(candidate);
            }
        }
    }

    /// Whether an index is defined at `index`.
    fn index_is_there(&mut self, index: u32) -> Result<bool, TpmError> {
        let (data, _) = self
            .context
            .execute_without_session(|c| c.get_capability(CapabilityType::Handles, index, 1))
            .map_err(classify)?;
        let CapabilityData::Handles(handles) = data else {
            return Err(TpmError::Failed(
                "the TPM answered with another kind of data".to_string(),
            ));
        };
        // The TPM gives the first handle from `index` on, which may be a later one.
        Ok(handles
            .into_inner()
            .into_iter()
            .any(|handle| u32::from(handle) == index))
    }

    /// An ESYS handle for the index at `index`, read from the TPM. [`Tpm::close_index`] gives it
    /// back.
    pub(super) fn open_index(&mut self, index: u32) -> Result<NvIndexHandle, TpmError> {
        let handle = NvIndexTpmHandle::new(index).map_err(failed)?;
        self.context
            .execute_without_session(|c| c.tr_from_tpm_public(TpmHandle::NvIndex(handle)))
            .map(NvIndexHandle::from)
            .map_err(classify)
    }

    /// Gives back an ESYS handle from [`Tpm::open_index`]; the index stays in the TPM.
    pub(super) fn close_index(&mut self, index: NvIndexHandle) {
        let mut object = ObjectHandle::from(index);
        let _ = self.context.tr_close(&mut object);
    }

    /// Removes the index at `index`, after a failed [`Tpm::make_unlock`]. An error is ignored: the
    /// make has failed already, and says so.
    fn undefine(&mut self, index: u32) {
        let _ = self.remove_index(index);
    }

    /// Removes the index at `index`, whatever it is: the caller has made it or checked it. The owner's
    /// password is assumed empty, as when it is defined.
    fn remove_index(&mut self, index: u32) -> Result<(), TpmError> {
        let handle = self.open_index(index)?;
        let removed = self
            .context
            .execute_with_session(Some(AuthSession::Password), |c| {
                c.nv_undefine_space(Provision::Owner, handle)
            });
        if removed.is_err() {
            self.close_index(handle);
        }
        removed.map_err(classify)
    }

    /// A policy session of `kind` (`Trial` to compute a digest, `Policy` to use one), unsalted:
    /// a policy session carries no secret of its own here.
    pub(super) fn policy_session(&mut self, kind: SessionType) -> Result<PolicySession, TpmError> {
        let session = self
            .context
            .start_auth_session(
                None,
                None,
                None,
                kind,
                SymmetricDefinition::Null,
                HashingAlgorithm::Sha256,
            )
            .map_err(classify)?
            .ok_or_else(|| TpmError::Failed("the TPM gave no session".to_string()))?;
        PolicySession::try_from(session).map_err(failed)
    }
}

/// The attributes of U, and nothing else: an ordinary index, written only through its policy
/// (`policyWrite`, no `authWrite`, no `ownerWrite`), read with its own empty password (`authRead`),
/// emptied at every reboot (`clear_stclear`), and exempt from the TPM's lockout (`noDA`, ADR-0029,
/// decision 5). Without `clear_stclear` the PIN would not be needed after a reboot
/// (`a_reboot_leaves_the_unlock_index_unwritten`); with `authWrite` anyone could write it.
fn unlock_attributes() -> Result<NvIndexAttributes, TpmError> {
    NvIndexAttributesBuilder::new()
        .with_nv_index_type(NvIndexType::Ordinary)
        .with_policy_write(true)
        .with_auth_read(true)
        .with_clear_stclear(true)
        .with_no_da(true)
        .build()
        .map_err(failed)
}

/// The 32 bytes of a SHA-256 policy digest.
fn digest_bytes(digest: &Digest) -> Result<[u8; 32], TpmError> {
    digest
        .value()
        .try_into()
        .map_err(|_| TpmError::Failed("a policy digest of another length".to_string()))
}

/// A [`Step`] as a [`TpmError`]: a refused PIN is a failure here, because the make was asked with
/// the PIN that K was made with.
fn step_error(step: Step) -> TpmError {
    match step {
        Step::WrongAuth => TpmError::Failed("the TPM refused the PIN-proof key".to_string()),
        Step::Tpm(error) => error,
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests;
