//! The PIN verifier backed by the TPM: the Agent stretches the PIN, the provider asks the TPM
//! (ADR-0021, decisions 2 and 3, spike 0011).
//!
//! In plain words: the PIN is never given to the TPM as typed, and the Agent never sees what the TPM
//! decides with. To check a PIN the Agent reads the user's record (salt, cost, key blobs), stretches
//! the PIN with them, and sends the 32 stretched bytes and the blobs to the provider; the TPM says
//! right or wrong. To set a PIN the first time it makes a salt, stretches, and asks the provider for
//! a key under that authorisation; to change it, the TPM changes the key's authorisation in place.
//!
//! With the Agent's own TPM key A (ADR-0029, decision 4), setting a PIN also makes the user's
//! unlock index U: the TPM's record that the PIN was entered since the machine started. The root
//! key then gets a second way in, the *match branch*, which a fingerprint or face match may use
//! only while U holds 1 and only with a fresh signature by A. A right PIN at the login or the lock
//! screen writes 1 to U ("opens the window"); the Agent writes 0 when the session locks (#502). A
//! record without U, or with a U made under an earlier A, works with the PIN only, as before: the
//! window is never opened for it, because an earlier A could not close it again.
//!
//! The same records serve the unlock state manager (#502), which closes the windows: the verifier
//! is its [`Closer`]. It closes only an index made with the Agent's current key, the only one it
//! can close.
//!
//! What counts as "not a wrong PIN" matters for the PIN lock: a record that cannot be trusted, a
//! provider that does not answer, a TPM in lockout and a PIN that is not text are all *not* a wrong
//! PIN, so they are never counted against the user (`PinMethod` treats them as unavailable).
//!
//! C4 component: `pinVerifier` ([workspace.dsl](https://github.com/Eggkeep/eggkeep-architecture/blob/main/workspace.dsl))

use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eggkeep_tpm_provider::client::{ClientError, TpmClient};
use eggkeep_tpm_provider::wire::{Auth, Password, TpmLimits, Unlock};
use zeroize::Zeroizing;

use super::enrol::PinEnrolment;
use super::{paused_for, KeyProbe, PinVerifier, VerifyError};
use crate::agentkey::{AgentKey, AgentKeySlot, NoKey};
use crate::audit::{Audit, Event, WindowNote};
use crate::passkey::portable::Renewal;
use crate::pinkdf::{stretch, KdfError, Params, SALT_BYTES};
use crate::pinlock::service::{PauseTry, PinLockService};
use crate::pinrecord::{
    now_unix, KeyedHistory, PinRecord, PinRecordStore, RecordError, UnlockRecord, MAX_HISTORY,
};
use crate::unlock::open::Opener;
use crate::unlock::{CloseFault, Closer};

/// Why a PIN could not be set or changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrolError {
    /// The user already has a PIN (setting one is for the first time only).
    AlreadyEnrolled,
    /// The user has no PIN to change.
    NotEnrolled,
    /// The current PIN is wrong.
    WrongPin,
    /// The new PIN is the current one or one of the last PINs that were replaced.
    Reused,
    /// The PIN is empty, not text or too long.
    BadPin(KdfError),
    /// The record cannot be trusted or written.
    Record,
    /// The provider or the TPM did not do it.
    Tpm(ClientError),
}

/// The PIN verifier of a machine that has a TPM provider.
pub struct TpmVerifier {
    /// The users' records.
    records: PinRecordStore,
    /// The provider.
    client: TpmClient,
    /// The cost a new PIN is stretched with.
    params: Params,
    /// The place of the Agent's TPM key A; without one a new PIN gets no unlock index and no window is
    /// opened.
    agent: Option<Arc<AgentKeySlot>>,
    /// Where a window left closed is recorded.
    audit: Option<Arc<Audit>>,
    /// What renews the list of portable passkeys after a PIN entry; without it there is no list.
    portable: Option<Arc<Renewal>>,
    /// Who ended the pause of every PIN with the account password; without it a pause holds for everybody.
    pin_lock: Option<Arc<PinLockService>>,
}

impl TpmVerifier {
    /// A verifier over `records` and the provider at `socket`, stretching new PINs with
    /// [`Params::DEFAULT`].
    pub fn new(records: PinRecordStore, socket: impl Into<PathBuf>) -> Self {
        Self {
            records,
            client: TpmClient::new(socket),
            params: Params::DEFAULT,
            agent: None,
            audit: None,
            portable: None,
            pin_lock: None,
        }
    }

    /// The same verifier with the Agent's key `agent`: a PIN set from now on gets an unlock index,
    /// and a right PIN at the login or lock screen opens the window of a record made with it.
    #[must_use]
    pub fn with_agent_key(self, agent: Arc<AgentKey>) -> Self {
        self.with_agent_key_slot(Arc::new(AgentKeySlot::filled(agent)))
    }

    /// The same verifier with the Agent's key in `slot`, where it may come later. A PIN is then set
    /// only when the key is there or the TPM refuses to make one, never because the provider was slow
    /// to start (#753).
    #[must_use]
    pub fn with_agent_key_slot(self, slot: Arc<AgentKeySlot>) -> Self {
        Self {
            agent: Some(slot),
            ..self
        }
    }

    /// The Agent's key when it is there now.
    fn agent_now(&self) -> Option<&Arc<AgentKey>> {
        self.agent.as_ref()?.get()
    }

    /// The same verifier recording to `audit` each window it leaves closed ([`WindowNote`]).
    #[must_use]
    pub fn with_audit(self, audit: Arc<Audit>) -> Self {
        Self {
            audit: Some(audit),
            ..self
        }
    }

    /// The same verifier renewing the list of portable passkeys with `renewal` (ADR-0035, amendment of
    /// 2026-12-23, point 3): when the passkey file is set up, and after each right PIN at the login or
    /// lock screen. A reset deletes the list.
    #[must_use]
    pub fn with_portable_passkeys(self, renewal: Arc<Renewal>) -> Self {
        Self {
            portable: Some(renewal),
            ..self
        }
    }

    /// The same verifier that lets a PIN through during a pause for whoever ended it in `lock` (ADR-0027,
    /// amendment of 2026-12-28, second part).
    #[must_use]
    pub fn with_pin_lock(self, lock: Arc<PinLockService>) -> Self {
        Self {
            pin_lock: Some(lock),
            ..self
        }
    }

    /// Records that the window of `uid` stays closed, because of `note`.
    fn note(&self, uid: u32, note: WindowNote) {
        if let Some(audit) = &self.audit {
            audit.record(Event::window(uid, note));
        }
    }

    /// The record's unlock index when it was made with the Agent's current key, the only one the
    /// Agent can close; `None` without an index or without that key.
    fn ours<'a>(&self, record: &'a PinRecord) -> Option<&'a Unlock> {
        let unlock = record.unlock.as_ref()?;
        let agent = self.agent_now()?;
        (agent.blobs.public == unlock.agent_public).then_some(&unlock.unlock)
    }

    /// The record's unlock index when it may be opened: there is one and it was made with the
    /// Agent's current key. An index of an earlier key is recorded and left closed.
    fn openable<'a>(&self, uid: u32, record: &'a PinRecord) -> Option<&'a Unlock> {
        let unlock = record.unlock.as_ref()?;
        match self.agent_now() {
            Some(agent) if agent.blobs.public == unlock.agent_public => Some(&unlock.unlock),
            _ => {
                self.note(uid, WindowNote::EarlierAgentKey);
                None
            }
        }
    }

    /// The same verifier stretching new PINs with `params`, for tests.
    #[must_use]
    pub fn with_params(self, params: Params) -> Self {
        Self { params, ..self }
    }

    /// Sets the PIN of `uid` for the first time.
    ///
    /// # Errors
    ///
    /// [`EnrolError`]; nothing is written unless the provider made the key.
    pub fn enrol(&self, uid: u32, pin: &[u8]) -> Result<(), EnrolError> {
        match self.records.load(uid) {
            Ok(None) => {}
            Ok(Some(_)) => return Err(EnrolError::AlreadyEnrolled),
            Err(RecordError::Untrusted) => return Err(EnrolError::Record),
        }
        let salt = random_salt().ok_or(EnrolError::Record)?;
        let auth = authorisation(pin, &salt, &self.params, uid).map_err(EnrolError::BadPin)?;
        // A provider that does not answer yet is no reason for a PIN without a window: such a PIN
        // could only be repaired by starting over (`a_pin_is_not_set_before_the_provider_answers`).
        let agent = match self.agent.as_ref().map(|slot| slot.wait()) {
            Some(Ok(agent)) => Some(agent),
            Some(Err(NoKey::NotYet)) => return Err(EnrolError::Tpm(ClientError::Failed)),
            Some(Err(NoKey::Refused)) | None => None,
        };
        // With A the root key gets the match branch and the user an unlock index, whose window the
        // PIN opens at once (`a_pin_set_with_the_agent_key_makes_an_unlock_index`). A failure there is
        // the enrolment's failure: no PIN-only key is made in its place.
        let (blobs, unlock) = match &agent {
            Some(agent) => {
                let (blobs, unlock) = self
                    .client
                    .enrol_with_unlock(auth, agent.blobs.clone(), agent.password())
                    .map_err(EnrolError::Tpm)?;
                let unlock = UnlockRecord {
                    unlock,
                    agent_public: agent.blobs.public.clone(),
                };
                (blobs, Some(unlock))
            }
            None => {
                self.note(uid, WindowNote::PinOnlyEnrolment);
                (self.client.enrol(auth).map_err(EnrolError::Tpm)?, None)
            }
        };
        let record = PinRecord {
            params: self.params,
            salt,
            blobs,
            changed_at: now_unix(),
            history: Vec::new(),
            keyed: None,
            unlock,
        };
        self.records.save(uid, &record).map_err(|_| {
            // Nothing names the index now (`an_enrolment_whose_record_cannot_be_saved_leaves_no_index`).
            self.forget_index(record.unlock);
            EnrolError::Record
        })
    }

    /// Has the TPM remove the unlock index in `unlock`, whose record is gone. A failure is logged and
    /// nothing more: the index then takes up a place in the TPM and opens nothing by itself. The line does
    /// not say whose it was; the audit entry of the reset does.
    fn forget_index(&self, unlock: Option<UnlockRecord>) {
        let Some(unlock) = unlock else { return };
        if self.client.forget_unlock(unlock.unlock).is_err() {
            eprintln!("eggkeep-agent: the TPM kept the unlock record of a deleted PIN, which nothing uses any more");
        }
    }

    /// Changes the PIN of `uid` from `old` to `new` in place: the TPM changes the key's
    /// authorisation, a new salt is made, and the record is replaced. The new PIN may not be the
    /// current one nor one of the last `history` PINs that were replaced (at most
    /// [`MAX_HISTORY`]); the replaced PIN is then remembered as a keyed hash made by the TPM with the
    /// user's history key (ADR-0021, amendments of 2026-11-20 and 2026-12-04).
    ///
    /// # Errors
    ///
    /// [`EnrolError`]; the record is replaced only after the TPM changed the key, and a wrong `old`
    /// changes nothing. [`EnrolError::Reused`] is answered only after the TPM has accepted `old`,
    /// so that nobody without the current PIN learns whether a PIN is a former one; a new PIN equal
    /// to the `old` one supplied is refused at once, which tells nothing about the real PIN.
    pub fn change_pin(
        &self,
        uid: u32,
        old: &[u8],
        new: &[u8],
        history: u32,
    ) -> Result<(), EnrolError> {
        let record = match self.records.load(uid) {
            Ok(Some(record)) => record,
            Ok(None) => return Err(EnrolError::NotEnrolled),
            Err(RecordError::Untrusted) => return Err(EnrolError::Record),
        };
        let old_auth =
            authorisation(old, &record.salt, &record.params, uid).map_err(EnrolError::BadPin)?;
        // The same PIN as the one supplied as current, in whatever form: refused without the TPM.
        let again =
            authorisation(new, &record.salt, &record.params, uid).map_err(EnrolError::BadPin)?;
        if same(&again, &old_auth) {
            return Err(EnrolError::Reused);
        }
        let keep = usize::try_from(history)
            .unwrap_or(MAX_HISTORY)
            .min(MAX_HISTORY);
        let pause_try = self
            .unless_paused(uid)
            .map_err(|_| EnrolError::Tpm(ClientError::Locked))?;
        // The TPM must first accept the current PIN, always: the answer of `change_auth` cannot tell a
        // wrong PIN from an outage, so a change that began there would count a provider that did
        // not answer as a wrong PIN (`a_change_with_no_provider_is_not_a_wrong_pin`, R-18, #360).
        // `verify` tells them apart: a wrong PIN is `Ok(false)`, a fault is an error.
        let checked = match &record.unlock {
            Some(unlock) => self.client.verify_bound(
                record.blobs.clone(),
                unlock.unlock.clone(),
                old_auth.clone(),
            ),
            None => self.client.verify(record.blobs.clone(), old_auth.clone()),
        };
        match checked {
            Ok(true) => {}
            Ok(false) => {
                spent(pause_try);
                return Err(EnrolError::WrongPin);
            }
            Err(other) => return Err(EnrolError::Tpm(other)),
        }
        // The PIN was right: the try goes back.
        drop(pause_try);
        if keep > 0 {
            // Only now is the history asked. Entries of the form before the history key are checked
            // this one last time; the record written below no longer holds them (ADR-0021,
            // amendment of 2026-12-04, point 7).
            for entry in record.history.iter().take(keep) {
                let hash =
                    stretch(new, &entry.salt, &entry.params, uid).map_err(EnrolError::BadPin)?;
                if same(hash.as_bytes(), &entry.hash) {
                    return Err(EnrolError::Reused);
                }
            }
        }
        let keyed = if keep > 0 {
            Some(self.keyed_history(uid, &record, &old_auth, old, new, keep)?)
        } else {
            None
        };
        // The new key's salt is never the history salt, so an entry is never a key's authorisation.
        let new_salt = loop {
            let salt = random_salt().ok_or(EnrolError::Record)?;
            if keyed.as_ref().is_none_or(|keyed| keyed.salt != salt) {
                break salt;
            }
        };
        let new_auth =
            authorisation(new, &new_salt, &self.params, uid).map_err(EnrolError::BadPin)?;
        // With an unlock index the PIN is the password of K too, and both change together: else the
        // old PIN would still open the window after the next start (#514;
        // `a_pin_change_moves_the_window_to_the_new_pin`). The current PIN was accepted just above,
        // so a refusal now is a fault and not a wrong PIN.
        let (blobs, unlock) = match record.unlock {
            Some(kept) => {
                let (blobs, unlock) = self
                    .client
                    .change_pin(record.blobs, kept.unlock, old_auth, new_auth)
                    .map_err(EnrolError::Tpm)?;
                let unlock = UnlockRecord {
                    unlock,
                    agent_public: kept.agent_public,
                };
                (blobs, Some(unlock))
            }
            None => (
                self.client
                    .change_auth(record.blobs, old_auth, new_auth)
                    .map_err(EnrolError::Tpm)?,
                None,
            ),
        };
        let changed_at = now_unix();
        self.records
            .save(
                uid,
                &PinRecord {
                    params: self.params,
                    salt: new_salt,
                    blobs,
                    changed_at,
                    history: Vec::new(),
                    keyed,
                    unlock,
                },
            )
            .map_err(|_| EnrolError::Record)
    }
}

impl TpmVerifier {
    /// The keyed history after a change from `old` to `new`, or [`EnrolError::Reused`] when `new` is
    /// one of the last `keep` PINs it remembers (ADR-0021, amendment of 2026-12-04). Both PINs are
    /// stretched under the history salt and hashed by the TPM with the history key in one request,
    /// which loads the key under the root key with `old_auth`; a record without a history key gets
    /// one, and a salt, now. Nothing is written here, and a provider that cannot be asked fails the
    /// change: the history is never skipped
    /// (`a_copy_of_the_history_cannot_be_tested_without_the_tpm`).
    fn keyed_history(
        &self,
        uid: u32,
        record: &PinRecord,
        old_auth: &Auth,
        old: &[u8],
        new: &[u8],
        keep: usize,
    ) -> Result<KeyedHistory, EnrolError> {
        let (params, salt, key, previous) = match &record.keyed {
            Some(keyed) => (
                keyed.params,
                keyed.salt,
                Some(keyed.key.clone()),
                keyed.entries.clone(),
            ),
            None => {
                let salt = loop {
                    let salt = random_salt().ok_or(EnrolError::Record)?;
                    if salt != record.salt {
                        break salt;
                    }
                };
                (self.params, salt, None, Vec::new())
            }
        };
        let inputs = vec![
            authorisation(new, &salt, &params, uid).map_err(EnrolError::BadPin)?,
            authorisation(old, &salt, &params, uid).map_err(EnrolError::BadPin)?,
        ];
        let answer = match self.client.history_macs_bound(
            record.blobs.clone(),
            record.unlock.as_ref().map(|unlock| unlock.unlock.clone()),
            old_auth.clone(),
            key,
            inputs,
        ) {
            Ok(Some(answer)) => answer,
            Ok(None) => return Err(EnrolError::WrongPin),
            Err(other) => return Err(EnrolError::Tpm(other)),
        };
        let [new_mac, old_mac] = answer.macs[..] else {
            return Err(EnrolError::Tpm(ClientError::Failed));
        };
        if previous
            .iter()
            .take(keep)
            .any(|entry| same(entry, &new_mac))
        {
            return Err(EnrolError::Reused);
        }
        Ok(KeyedHistory {
            params,
            salt,
            key: answer.key,
            entries: std::iter::once(old_mac)
                .chain(previous)
                .take(keep)
                .collect(),
        })
    }
}

/// Whether two 32-byte values are equal, comparing every byte.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b)
        .fold(0_u8, |difference, (x, y)| difference | (x ^ y))
        == 0
}

/// How long the parts of one PIN check took, for the journal (#889): a person waits for their sum, and only this
/// says which part is slow on their computer. It holds no PIN and nothing made from one. The part "unlock window" is
/// there only after a right PIN, which the audit log says anyway.
struct Stopwatch {
    /// When the part that runs now began.
    began: Instant,
    /// The parts that are done.
    parts: Vec<(&'static str, Duration)>,
}

impl Stopwatch {
    /// One that starts now.
    fn start() -> Self {
        Self {
            began: Instant::now(),
            parts: Vec::new(),
        }
    }

    /// The part `name` is done, and the next one begins.
    fn done(&mut self, name: &'static str) {
        let now = Instant::now();
        self.parts.push((name, now - self.began));
        self.began = now;
    }

    /// `1830 ms: TPM limits 20, stretching 210, TPM key 610, unlock window 990`.
    fn in_words(&self) -> String {
        let total: Duration = self.parts.iter().map(|(_, took)| *took).sum();
        let parts: Vec<String> = self
            .parts
            .iter()
            .map(|(name, took)| format!("{name} {}", took.as_millis()))
            .collect();
        format!("{} ms: {}", total.as_millis(), parts.join(", "))
    }
}

impl TpmVerifier {
    /// The record of `uid` and `pin` stretched with it. Nobody has checked the PIN yet.
    fn stretch_for(&self, uid: u32, pin: &[u8]) -> Result<(PinRecord, Auth), VerifyError> {
        let Ok(Some(record)) = self.records.load(uid) else {
            return Err(VerifyError);
        };
        let auth =
            authorisation(pin, &record.salt, &record.params, uid).map_err(|_| VerifyError)?;
        Ok((record, auth))
    }

    /// Refuses while every PIN is paused, before one is sent to the TPM (ADR-0024, amendment of
    /// 2026-12-28; `a_paused_pin_is_never_sent_to_the_tpm`). Whoever ended the pause with the account
    /// password gets one of their tries, reserved before the TPM is asked: a wrong PIN spends it
    /// ([`spent`]), anything else gives it back
    /// (`three_wrong_pins_after_the_early_end_pause_the_pin_again`). A count below half is told to the
    /// PIN lock, so that the next pause can be ended again. A count that cannot be read is no pause:
    /// the provider's own stop then decides
    /// (`an_unreadable_tpm_count_claims_no_pause`). Checks that run at the same time may each spend a
    /// try after they looked; that stop is behind them too.
    fn unless_paused(&self, uid: u32) -> Result<Option<PauseTry>, VerifyError> {
        let Ok(limits) = self.client.limits() else {
            return Ok(None);
        };
        let lock = self.pin_lock.as_ref();
        if limits.paused_secs().is_none() {
            if let Some(lock) = lock {
                lock.pause_over();
            }
            return Ok(None);
        }
        if limits.held_back_secs().is_some() {
            return Err(VerifyError);
        }
        lock.and_then(|lock| lock.reserve_pause_try(uid))
            .map(Some)
            .ok_or(VerifyError)
    }

    /// The record of `uid` and the stretched PIN, when the TPM says that `pin` is right; `None` when
    /// it says wrong. The TPM is asked once. `watch` learns how long each part took.
    fn checked(
        &self,
        uid: u32,
        pin: &[u8],
        watch: &mut Stopwatch,
    ) -> Result<Option<(PinRecord, Auth)>, VerifyError> {
        let pause_try = self.unless_paused(uid)?;
        watch.done("TPM limits");
        let (record, auth) = self.stretch_for(uid, pin)?;
        watch.done("stretching");
        let blobs = record.blobs.clone();
        let right = match &record.unlock {
            None => self.client.verify(blobs, auth.clone()),
            Some(unlock) => self
                .client
                .verify_bound(blobs, unlock.unlock.clone(), auth.clone()),
        }
        .map_err(|_| VerifyError)?;
        watch.done("TPM key");
        if !right {
            spent(pause_try);
        }
        Ok(right.then_some((record, auth)))
    }
}

impl PinVerifier for TpmVerifier {
    fn available(&self, uid: u32) -> bool {
        matches!(self.records.load(uid), Ok(Some(_)))
    }

    fn verify(&self, uid: u32, pin: &[u8]) -> Result<bool, VerifyError> {
        self.verify_and_open(uid, pin, false)
    }

    /// The PIN is checked against the root key, with its unlock index when the record has one; only
    /// a right PIN with `opens_window` then writes 1 to the index, so a wrong PIN costs one count in
    /// the TPM's lockout and not two. The window opens only for an index of the Agent's current key.
    fn verify_and_open(
        &self,
        uid: u32,
        pin: &[u8],
        opens_window: bool,
    ) -> Result<bool, VerifyError> {
        let mut watch = Stopwatch::start();
        let checked = self.checked(uid, pin, &mut watch)?;
        let Some((record, auth)) = checked else {
            note_times(&watch);
            return Ok(false);
        };
        if opens_window {
            if let Some(portable) = &self.portable {
                let unlock = record.unlock.as_ref().map(|kept| kept.unlock.clone());
                portable.start(uid, record.blobs.clone(), unlock, auth.clone());
            }
            if let Some(unlock) = self.openable(uid, &record).cloned() {
                // A failed write leaves the window closed, which is safe; the PIN stays right.
                if !matches!(
                    self.client.open_window(record.blobs, unlock, auth),
                    Ok(true)
                ) {
                    self.note(uid, WindowNote::NotOpened);
                }
            }
        }
        if opens_window {
            watch.done("unlock window");
        }
        note_times(&watch);
        Ok(true)
    }

    fn stretched(&self, uid: u32, pin: &[u8]) -> Result<Auth, VerifyError> {
        self.stretch_for(uid, pin).map(|(_, auth)| auth)
    }

    fn held_back_for(&self, uid: u32) -> Option<u32> {
        let ended = self
            .pin_lock
            .as_ref()
            .is_some_and(|lock| lock.pause_ended(uid));
        paused_for(&self.client.limits().ok()?, ended)
    }

    fn pause_try(&self, uid: u32) -> Result<Option<PauseTry>, VerifyError> {
        self.unless_paused(uid)
    }
}

/// Writes the times of one PIN check to the journal.
fn note_times(watch: &Stopwatch) {
    eprintln!("eggkeep-agent: a PIN was checked in {}", watch.in_words());
}

/// A wrong PIN spends the try that was reserved during a pause, if there was a pause.
fn spent(pause_try: Option<PauseTry>) {
    if let Some(pause_try) = pause_try {
        pause_try.failed();
    }
}

/// The authorisation value for `pin` of the user `uid`: stretched for that user, in a wiped buffer.
fn authorisation(
    pin: &[u8],
    salt: &[u8; SALT_BYTES],
    params: &Params,
    uid: u32,
) -> Result<Auth, KdfError> {
    let stretched = stretch(pin, salt, params, uid)?;
    Ok(Zeroizing::new(*stretched.as_bytes()))
}

/// A salt of random bytes from the system; `None` if it cannot be read. The bytes come from the
/// device and are collected, not written over a fixed array: a static analysis cannot then mistake a
/// zero-filled buffer for a hard-coded salt.
fn random_salt() -> Option<[u8; SALT_BYTES]> {
    let mut bytes = Vec::with_capacity(SALT_BYTES);
    File::open("/dev/urandom")
        .ok()?
        .take(SALT_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    bytes.try_into().ok()
}

impl PinEnrolment for TpmVerifier {
    fn has_pin(&self, uid: u32) -> bool {
        matches!(self.records.load(uid), Ok(Some(_)))
    }

    fn tpm_is_software(&self) -> Option<bool> {
        self.client.is_software().ok()
    }

    fn set(&self, uid: u32, pin: &[u8]) -> Result<(), EnrolError> {
        self.enrol(uid, pin)
    }

    fn change(&self, uid: u32, old: &[u8], new: &[u8], history: u32) -> Result<(), EnrolError> {
        self.change_pin(uid, old, new, history)
    }

    /// The sealed password of the passkey file goes first: when that fails, the PIN stays and a second
    /// reset starts from the same place (`a_reset_deletes_the_sealed_password`). The unlock index in the
    /// TPM goes last, when no record needs it any more, and a TPM that does not do it stops no reset,
    /// which is the way out of a forgotten PIN (`reset_removes_the_unlock_record_from_the_tpm`,
    /// `a_reset_succeeds_when_the_tpm_does_not_answer`). A record that cannot be trusted names no index.
    fn forget(&self, uid: u32) -> Result<(), EnrolError> {
        let index = self.records.load(uid).ok().flatten().and_then(|r| r.unlock);
        let sealed = || self.records.delete_sealed(uid);
        match &self.portable {
            // With its list, so that a renewal that was under way does not write it again.
            Some(portable) => portable.list.delete_after(uid, sealed),
            None => sealed(),
        }
        .and_then(|()| self.records.delete(uid))
        .map_err(|_| EnrolError::Record)?;
        self.forget_index(index);
        Ok(())
    }

    fn seal_file_password(
        &self,
        uid: u32,
        pin: &[u8],
        password: Password,
    ) -> Result<(), EnrolError> {
        let record = match self.records.load(uid) {
            Ok(Some(record)) => record,
            Ok(None) => return Err(EnrolError::NotEnrolled),
            Err(RecordError::Untrusted) => return Err(EnrolError::Record),
        };
        let auth =
            authorisation(pin, &record.salt, &record.params, uid).map_err(EnrolError::BadPin)?;
        let unlock = record.unlock.map(|kept| kept.unlock);
        let sealed = self
            .client
            .seal_password(record.blobs.clone(), unlock.clone(), auth.clone(), password)
            .map_err(EnrolError::Tpm)?
            .ok_or(EnrolError::WrongPin)?;
        self.records
            .save_sealed(uid, &sealed)
            .map_err(|_| EnrolError::Record)?;
        if let Some(portable) = &self.portable {
            portable.start(uid, record.blobs, unlock, auth);
        }
        Ok(())
    }

    fn held_back_until_retry(&self, uid: u32) -> Option<u32> {
        self.held_back_for(uid)
    }
}

impl KeyProbe for TpmVerifier {
    fn key_loads(&self, uid: u32) -> Option<bool> {
        let Ok(Some(record)) = self.records.load(uid) else {
            return None;
        };
        self.client
            .key_loads_bound(record.blobs, record.unlock.map(|unlock| unlock.unlock))
            .ok()
    }

    fn pin_changed_at(&self, uid: u32) -> Option<u64> {
        match self.records.load(uid) {
            Ok(Some(record)) => Some(record.changed_at),
            Ok(None) | Err(_) => None,
        }
    }

    fn pin_record(&self, uid: u32) -> super::PinRecordState {
        match self.records.load(uid) {
            Ok(Some(record)) => super::PinRecordState::Set(record.changed_at),
            Ok(None) => super::PinRecordState::Absent,
            Err(_) => super::PinRecordState::Damaged,
        }
    }

    fn tpm_limits(&self) -> Option<TpmLimits> {
        self.client.limits().ok()
    }

    fn software_tpm(&self) -> Option<bool> {
        self.client.is_software().ok()
    }
}

impl Opener for TpmVerifier {
    /// Asks the TPM whether the unlock index of `uid` was written since the start. `false` without a
    /// record, without an index of the Agent's current key, and without an answer
    /// (`without_an_answer_from_the_tpm_only_the_pin_is_accepted`).
    fn pin_typed_since_start(&self, uid: u32) -> bool {
        let Ok(Some(record)) = self.records.load(uid) else {
            return false;
        };
        self.ours(&record)
            .cloned()
            .is_some_and(|unlock| self.client.pin_typed_since_start(unlock).unwrap_or(false))
    }

    fn open_after_match(&self, uid: u32) -> bool {
        let Ok(Some(record)) = self.records.load(uid) else {
            return false;
        };
        let (Some(unlock), Some(agent)) = (self.ours(&record).cloned(), self.agent_now()) else {
            return false;
        };
        let opened = self.client.open_window_by_match(
            record.blobs,
            unlock,
            agent.blobs.clone(),
            agent.password(),
        );
        self.noted(uid, opened)
    }

    /// A window that is open already is left alone, which spares a hardware TPM the write.
    fn open_with_pin(&self, uid: u32, pin: Auth) -> bool {
        let Ok(Some(record)) = self.records.load(uid) else {
            return false;
        };
        let Some(unlock) = self.openable(uid, &record).cloned() else {
            return false;
        };
        if self.client.window_is_open(unlock.clone()).unwrap_or(false) {
            return true;
        }
        let opened = self.client.open_window(record.blobs, unlock, pin);
        self.noted(uid, opened)
    }
}

impl TpmVerifier {
    /// Whether `opened` says that the window is open; one that could not be opened is recorded.
    fn noted(&self, uid: u32, opened: Result<bool, ClientError>) -> bool {
        let open = matches!(opened, Ok(true));
        if !open {
            self.note(uid, WindowNote::NotOpened);
        }
        open
    }
}

impl Closer for TpmVerifier {
    /// The users whose record can be trusted and has an unlock index made with the Agent's current
    /// key. Without that key there are none: no window of this Agent can be open.
    fn holders(&self) -> Vec<u32> {
        self.records
            .uids()
            .into_iter()
            .filter(|uid| {
                matches!(self.records.load(*uid), Ok(Some(record)) if self.ours(&record).is_some())
            })
            .collect()
    }

    /// Writes 0 to the index of `uid` with the Agent's key, signing the TPM's fresh number for that
    /// one write (`closing_the_window_writes_zero_to_the_unlock_index` in the provider).
    fn close(&self, uid: u32) -> Result<(), CloseFault> {
        let Ok(Some(record)) = self.records.load(uid) else {
            return Err(CloseFault);
        };
        let (Some(unlock), Some(agent)) = (self.ours(&record).cloned(), self.agent_now()) else {
            return Err(CloseFault);
        };
        self.client
            .close_window(record.blobs, unlock, agent.blobs.clone(), agent.password())
            .map_err(|_| CloseFault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_times_of_a_check_are_named_and_added_up() {
        let part = |name, ms| (name, Duration::from_millis(ms));
        let watch = Stopwatch {
            began: Instant::now(),
            parts: vec![
                part("TPM limits", 20),
                part("stretching", 210),
                part("TPM key", 610),
                part("unlock window", 990),
            ],
        };
        assert_eq!(
            watch.in_words(),
            "1830 ms: TPM limits 20, stretching 210, TPM key 610, unlock window 990"
        );
    }

    #[test]
    fn each_part_is_measured_on_its_own() {
        let mut watch = Stopwatch::start();
        std::thread::sleep(Duration::from_millis(30));
        watch.done("first");
        watch.done("second");
        assert!(watch.parts[0].1 >= Duration::from_millis(30));
        assert!(watch.parts[1].1 < Duration::from_millis(30));
    }
}
