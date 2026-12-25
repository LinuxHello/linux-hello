//! The Agent's passkey back end: passkeys from the TPM provider, behind a presence check (#587 and
//! #588, parts 4 and 5 of #580; ADR-0033, decision 5; decision #590, option A).
//!
//! In plain words: a browser asks the virtual security key to create a passkey or to sign in with
//! one. The Agent has already checked who asks and which fields the request carries
//! (`bus/ctap.rs`). This back end answers it:
//!
//! 1. **Routing** (ADR-0018). The merged policy says which provider serves the relying party. A
//!    website routed to KeePassXC is served with portable passkeys (below) and never from the TPM
//!    (`a_keepassxc_route_is_never_served_from_the_tpm`). Refused without a prompt and without a key
//!    call is a request for
//!    which the policy asks for two methods, because a request takes one gesture
//!    (`a_passkey_that_needs_two_methods_is_refused_without_a_prompt_or_a_key_call`).
//! 2. **Allow list.** A sign-in names the credential IDs the site knows. Only IDs this Agent
//!    made for this relying party under the user's present root key, which the tag in the ID tells
//!    without the key (`webauthn.rs`), and resident IDs the Credential Index holds for this relying
//!    party, go further; with none left the answer is "no credentials", without a prompt
//!    (`an_allow_list_with_no_decodable_id_is_0x2e_without_a_prompt`,
//!    `a_handle_of_another_rp_is_dropped_before_the_prompt`,
//!    `a_silent_probe_for_an_id_of_another_tpm_is_0x2e`). A sign-in with no allow list asks
//!    for a resident passkey: the candidates are the index's records for the relying party,
//!    newest first (`an_assertion_without_an_allow_list_answers_from_the_index_with_one_signature`).
//!    With more than one the person picks the account in the prompt window before anything counts,
//!    and only that passkey signs (ADR-0020, amendment of 2026-12-23;
//!    `the_chosen_passkey_is_the_one_that_signs`).
//!    A creation names the IDs the user already has there (the exclude list). One of those IDs in
//!    it ends the creation without a key, but only after the gesture, so nobody learns without one
//!    that the ID is known (`an_excluded_resident_passkey_is_refused_only_after_the_gesture`,
//!    `an_excluded_self_contained_passkey_is_refused_only_after_the_gesture`). An ID of another
//!    computer of the user stops nothing
//!    (`an_id_of_another_tpm_in_the_exclude_list_does_not_stop_a_creation`).
//! 3. **One gesture.** The back end says that the request waits for the user, then asks the
//!    [`Presence`] check for one gesture (`waiting_is_called_before_the_presence_check`). No
//!    gesture, no key call (`signature_without_a_sensor_gesture_is_refused_when_policy_requires_it`).
//!    The Agent asks through the prompt window ([`window::WindowPresence`]). [`NoPrompt`] is the
//!    check of an Agent without one: it refuses every request and `getInfo` offers no user
//!    verification (`no_prompt_advertises_no_uv_and_refuses_every_ceremony`).
//!    A PIN arrives unchecked, with its try counted: the TPM accepts or refuses it when the key is
//!    used, in one operation and not two (#690). A wrong one ends the request and counts once
//!    (`a_wrong_pin_is_counted_once_and_ends_the_request`). A request that ends without the TPM
//!    having judged the PIN has it checked on its own before it answers
//!    (`a_right_pin_clears_the_count_even_when_the_signature_fails`,
//!    `a_wrong_pin_is_never_told_that_a_passkey_is_excluded`).
//! 4. **The key.** The TPM provider makes the passkey key, or signs with it ([`TpmKeys`]). For a
//!    non-resident passkey the credential ID is the provider's self-contained blob, and the Agent
//!    keeps no state. For a resident one (`rk`) the Agent writes a record to the
//!    [`CredentialIndex`] and the credential ID is the record's random handle, which carries no
//!    key material (`a_resident_creation_writes_one_record_and_returns_its_handle`). A sign-in
//!    tries at most [`MAX_ALLOW_TRIES`] candidates and stops at the first that signs: one gesture,
//!    one signature (`assertion_tries_at_most_eight_ids_and_stops_at_the_first_signature`). A
//!    resident answer carries the user id, and the user's names only when this request verified
//!    the user (`user_names_are_returned_only_with_uv`).
//!    When a passkey is made for a website whose policy sets `require_second_credential`, the window
//!    reminds the person to make a second one elsewhere. It is a reminder and stops nothing
//!    (`a_new_passkey_for_a_website_that_needs_a_second_one_shows_the_reminder`; ADR-0018,
//!    amendment of 2026-12-23).
//! 5. **Flags.** `UV` is set only when the request asked for it and this request's gesture
//!    verified the user (`uv_flag_is_set_only_after_verification_for_this_request`).
//! 6. **Audit.** One record per ceremony, with the first 8 bytes of the relying party's hash and
//!    never its name (`the_audit_record_carries_the_rp_hash_prefix_and_no_rp_text`).
//!
//! **Portable passkeys** (ADR-0035, #580) are in the person's passkey file, and only the KeePassXC bridge
//! opens it. Before the gesture the Agent knows them from its list alone, so no website can make it open
//! the file (`the_passkey_file_is_never_opened_for_a_silent_probe`). After the gesture the TPM gives back
//! the file's password, and the bridge looks in the file and signs ([`portable::PasskeyFile`]). The gesture
//! counts as for a passkey in the TPM. A website that names no passkey and fits several makes the person
//! pick the account first, by the names in the list (`a_portable_passkey_is_chosen_by_its_account_name`).
//!
//! A creation makes the passkey in the file (#711). A person who has set up no passkey file is refused
//! before the prompt (`without_a_passkey_file_a_creation_is_refused_before_the_prompt`), and nothing is
//! ever made in the TPM instead.
//!
//! Browsers also send requests that are not a ceremony but a question to the key, a *probe*. None
//! of them asks the user or uses a key, so one sign-in gives one prompt and one signature
//! (ADR-0020, point 4; `repeated_assertion_for_one_ceremony_prompts_once`):
//!
//! - **Silent probe:** a sign-in with `up=false`. Firefox sends one before the real request, to
//!   learn whether the key knows a credential. The answer names the first candidate of the allow
//!   list and carries no flag and a signature that verifies under no key
//!   (`a_silent_probe_is_answered_without_the_key_and_never_verifies`). It never names the user,
//!   and without an allow list it says "no credentials" whatever the index holds
//!   (`a_silent_probe_names_no_user_and_tells_nothing_without_an_allow_list`). It leaves no audit
//!   record, because no key was used.
//! - **Selection probe:** a creation for one of [`SELECTION_PROBES`]. It is refused
//!   (`selection_probes_are_refused_without_a_prompt_or_a_key_call`).
//!
//! A silent probe is answered only for a passkey of this TPM. Firefox sends one probe for each ID
//! of the list and then uses only the first one that is known, so an answer for an ID of another
//! computer would hide the right one.
//!
//! Every failure is a refusal (invariant 3): a missing PIN record, a closed window, a provider
//! error, an index that cannot be trusted or a TPM in lockout never falls back to anything
//! (`an_untrusted_index_fails_closed_with_0x2e`).
//!
//! A refusal is final: the same request is not asked again (`refusals.rs`, #738).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)): it answers the `Ctap*` members. The model has no Agent component for the CTAP back end yet (ADR-0033, point 8; drift noted in #592).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use linuxhello_dbus::{ctap_status, passkey_notice};
use linuxhello_kpxc_bridge::wire::Named;
use linuxhello_tpm_provider::client::{ClientError, TpmClient};
use linuxhello_tpm_provider::wire::{Auth, Blobs, MadeCredential, Password, Unlock};
use zbus::OwnedVariant;

use crate::agentkey::{AgentKey, AgentKeySlot};
use crate::api::ApiError;
use crate::audit::{Audit, Event};
use crate::bus::ctap::{Answer, Cancel, Command, CtapBackend, Fields};
use crate::credindex::{self, CredentialIndex, IndexError, Record};
use crate::pinlock::service::{Attempt, PinLockService};
use crate::pinrecord::{now_unix, PinRecord, PinRecordStore};
use crate::policy::schema::RpProvider;
use crate::policy::Policy;
use crate::webauthn::{
    assertion_auth_data, creation_auth_data, der_signature, encode_credential_id,
    own_credential_id, rp_id_hash, signed_digest, FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV,
};

pub mod portable;
pub mod refusals;
pub mod window;

use portable::{NewPasskey, NoSignature, PortableKeys, SignIn};
use refusals::Refusals;

#[cfg(test)]
mod tests;

/// CTAP2 status: the user did not give the gesture, or the authenticator refused it.
pub const OPERATION_DENIED: u8 = 0x27;
/// CTAP2 status: the request is not allowed.
pub const NOT_ALLOWED: u8 = 0x30;
/// CTAP2 status: the authenticator does not support a requested option (here `rk` without an
/// index).
pub const UNSUPPORTED_OPTION: u8 = 0x2B;
/// CTAP2 status: the user already has a passkey the website listed as excluded.
pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
/// CTAP2 status: the authenticator has no room for another resident credential.
pub const KEY_STORE_FULL: u8 = 0x28;
/// CTAP2 status: another error.
pub const ERR_OTHER: u8 = 0x7F;
/// CTAP2 status: none of the offered algorithms is supported.
pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;

/// The most credential IDs of one allow list that reach the provider: at most this many refusals
/// per request.
pub const MAX_ALLOW_TRIES: usize = 8;

/// The relying parties of the browsers' selection probes: Chromium's `.dummy` and Firefox's
/// `make.me.blink` (spike 0120). They create a passkey for nobody, to make a key ask for a touch.
pub const SELECTION_PROBES: [&str; 2] = [".dummy", "make.me.blink"];

/// `r = 0, s = 0`: a signature that verifies under no key, because ECDSA requires both numbers to
/// be at least 1.
const NEVER_VERIFIES: [u8; 64] = [0; 64];

/// COSE algorithm ES256, the only one the TPM passkey key has.
const ES256: i64 = -7;

/// What the user did for this one request.
pub enum Gesture {
    /// The user entered a PIN, which the TPM has not judged yet.
    Pin(TypedPin),
    /// A fingerprint match, within the user's open unlock window (ADR-0029). A face match is no
    /// gesture: a face can match without the person doing anything (ADR-0020, point 1).
    Match,
}

/// A PIN the user entered for one request, right or wrong: only the TPM can tell, when the PIN is
/// used. It cannot exist without its try, which was counted in the PIN lock before. Dropped
/// without an answer of the TPM, it gives the try back.
pub struct TypedPin {
    /// The stretched PIN: the root key's authorisation, if the PIN is right.
    auth: Auth,
    /// The counted try.
    attempt: Attempt<Arc<PinLockService>>,
    /// When the PIN came, in seconds since the Unix epoch.
    at: u64,
}

impl TypedPin {
    /// The stretched PIN `auth`, which came at time `at` and is counted in `attempt`.
    #[must_use]
    pub fn new(auth: Auth, attempt: Attempt<Arc<PinLockService>>, at: u64) -> Self {
        Self { auth, attempt, at }
    }

    /// Settles the try with what the TPM said: `Some(true)` for a right PIN, `Some(false)` for a
    /// wrong one, `None` when it could not be asked. Whether the PIN is right and the lock took
    /// note of it.
    fn settle(self, right: Option<bool>) -> bool {
        match right {
            Some(true) => self.attempt.succeeded().is_ok(),
            Some(false) => {
                let _ = self.attempt.failed(self.at);
                false
            }
            None => false,
        }
    }
}

/// Why there is no gesture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoGesture {
    /// The user, the policy or the prompt refused.
    Refused,
    /// The request was cancelled while it waited.
    Cancelled,
}

/// One account the person can pick when several passkeys fit a request (ADR-0020, amendment of
/// 2026-12-23). The names are what the website sent when the passkey was made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The account name, empty when the website gave none.
    pub name: String,
    /// The display name, empty when the website gave none.
    pub display_name: String,
    /// When the passkey was made, in seconds since the Unix epoch.
    pub created_at: u64,
}

/// The check that asks the user for one gesture per request (ADR-0020, point 4).
pub trait Presence: Send + Sync {
    /// Whether a gesture of `uid` can verify the user now: `getInfo`'s `uv` (ADR-0020, point 2).
    fn can_verify(&self, uid: u32) -> bool;

    /// Asks `uid` for one gesture for `rp_id`; ends early when `cancel` fires.
    ///
    /// # Errors
    ///
    /// [`NoGesture`] when there is no gesture.
    fn ask(&self, uid: u32, rp_id: &str, cancel: &Cancel) -> Result<Gesture, NoGesture>;

    /// The same as [`Presence::ask`], and shows the person the notices with the codes `notices`
    /// ([`passkey_notice`]) while it asks. A check that cannot show them asks as usual, because a
    /// notice never stops a passkey (ADR-0018, amendment of 2026-12-23).
    ///
    /// # Errors
    ///
    /// [`NoGesture`] when there is no gesture.
    fn ask_noting(
        &self,
        uid: u32,
        rp_id: &str,
        _notices: &[&'static str],
        cancel: &Cancel,
    ) -> Result<Gesture, NoGesture> {
        self.ask(uid, rp_id, cancel)
    }

    /// Asks `uid` to pick one of `accounts` and then for one gesture for it. Returns the gesture and
    /// the place of the picked account in `accounts`. A check that cannot ask this refuses.
    ///
    /// # Errors
    ///
    /// [`NoGesture`] when no account was picked or there is no gesture.
    fn ask_which(
        &self,
        _uid: u32,
        _rp_id: &str,
        _accounts: &[Account],
        _cancel: &Cancel,
    ) -> Result<(Gesture, usize), NoGesture> {
        Err(NoGesture::Refused)
    }
}

/// The presence check of an Agent without a prompt window: it cannot verify and refuses every
/// request.
pub struct NoPrompt;

impl Presence for NoPrompt {
    fn can_verify(&self, _uid: u32) -> bool {
        false
    }

    fn ask(&self, _uid: u32, _rp_id: &str, _cancel: &Cancel) -> Result<Gesture, NoGesture> {
        Err(NoGesture::Refused)
    }
}

/// The provider calls of a passkey, for one gesture (#583).
pub trait PasskeyKeys: Send + Sync {
    /// The public part of the user's root key, by which the Agent recognises its own credential
    /// IDs. A PIN change keeps it; a reset and another TPM have another one
    /// (`an_id_is_still_recognised_after_a_pin_change_and_not_after_a_reset`). `None` without a PIN
    /// record that can be trusted: then no self-contained ID is recognised.
    fn root_public(&self, uid: u32) -> Option<Vec<u8>>;

    /// Whether `pin` opens the root key of `uid`, asked on its own: for a request that ended without
    /// the TPM having judged the PIN. A wrong one counts in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the provider or the TPM did not answer.
    fn pin_opens(&self, uid: u32, pin: &TypedPin) -> Result<bool, ClientError>;

    /// Makes a passkey key for `rp_id_hash`. `Ok(None)` when the gesture does not open the root key.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the provider or the TPM did not do it.
    fn make(
        &self,
        uid: u32,
        gesture: &Gesture,
        rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError>;

    /// Signs `digest` with the passkey key `key` under `site_key`, for `rp_id_hash`. `Ok(None)`
    /// when the gesture does not open the root key.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the provider or the TPM refused, such as for a key of another relying
    /// party.
    fn sign(
        &self,
        uid: u32,
        gesture: &Gesture,
        site_key: Blobs,
        key: Blobs,
        rp_id_hash: [u8; 32],
        digest: [u8; 32],
    ) -> Result<Option<[u8; 64]>, ClientError>;
}

/// The passkey keys of the TPM provider, opened with the user's PIN record.
pub struct TpmKeys {
    /// The users' PIN records.
    records: PinRecordStore,
    /// The provider.
    client: TpmClient,
    /// The place of the Agent's TPM key A; without the key a match gesture opens nothing.
    agent: Option<Arc<AgentKeySlot>>,
}

impl TpmKeys {
    /// The keys of the provider at `socket`, opened with the records in `records`.
    pub fn new(records: PinRecordStore, socket: impl Into<PathBuf>) -> Self {
        Self {
            records,
            client: TpmClient::new(socket),
            agent: None,
        }
    }

    /// The same keys with the Agent's key `agent`, which a match gesture needs.
    #[must_use]
    pub fn with_agent_key(self, agent: Arc<AgentKey>) -> Self {
        self.with_agent_key_slot(Arc::new(AgentKeySlot::filled(agent)))
    }

    /// The same keys with the Agent's key in `slot`, where it may come later (#753).
    #[must_use]
    pub fn with_agent_key_slot(self, slot: Arc<AgentKeySlot>) -> Self {
        Self {
            agent: Some(slot),
            ..self
        }
    }

    /// The record of `uid`. A missing or untrusted record is a provider failure: a refusal.
    fn record(&self, uid: u32) -> Result<PinRecord, ClientError> {
        match self.records.load(uid) {
            Ok(Some(record)) => Ok(record),
            Ok(None) | Err(_) => Err(ClientError::Failed),
        }
    }

    /// The record's unlock index and the Agent key, when a match may use them: the index was made
    /// with the Agent's current key. The same rule as `TpmVerifier::openable`.
    fn openable<'a>(&'a self, record: &'a PinRecord) -> Option<(&'a Unlock, &'a AgentKey)> {
        let unlock = record.unlock.as_ref()?;
        let agent = self.agent.as_ref()?.get()?;
        (agent.blobs.public == unlock.agent_public).then_some((&unlock.unlock, agent))
    }

    /// The password in `sealed`, opened with `gesture`. `Ok(None)` when the gesture does not open the root
    /// key; a wrong PIN counts in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the provider or the TPM did not do it.
    pub fn unseal(
        &self,
        uid: u32,
        gesture: &Gesture,
        sealed: Blobs,
    ) -> Result<Option<Password>, ClientError> {
        let record = self.record(uid)?;
        match gesture {
            Gesture::Pin(pin) => self.client.unseal_password(
                record.blobs,
                record.unlock.map(|kept| kept.unlock),
                pin.auth.clone(),
                sealed,
            ),
            Gesture::Match => {
                let Some((unlock, agent)) = self.openable(&record) else {
                    return Ok(None);
                };
                self.client.unseal_password_by_match(
                    record.blobs.clone(),
                    unlock.clone(),
                    agent.blobs.clone(),
                    agent.password(),
                    sealed,
                )
            }
        }
    }

    /// Whether a match would open the root key of `uid` now, which only the TPM knows (ADR-0029).
    /// It makes and uses no passkey key. `false` when the window is closed and for every failure
    /// (`the_agent_asks_the_tpm_whether_a_match_would_open_the_root_key`). The window can close
    /// right after a `true`, so a match can still be refused.
    pub fn match_opens(&self, uid: u32) -> bool {
        let Ok(record) = self.record(uid) else {
            return false;
        };
        self.openable(&record).is_some_and(|(unlock, agent)| {
            self.client
                .open_by_match(
                    record.blobs.clone(),
                    unlock.clone(),
                    agent.blobs.clone(),
                    agent.password(),
                )
                .unwrap_or(false)
        })
    }
}

impl PasskeyKeys for TpmKeys {
    fn root_public(&self, uid: u32) -> Option<Vec<u8>> {
        self.record(uid).ok().map(|record| record.blobs.public)
    }

    fn pin_opens(&self, uid: u32, pin: &TypedPin) -> Result<bool, ClientError> {
        let record = self.record(uid)?;
        match record.unlock {
            Some(unlock) => self
                .client
                .verify_bound(record.blobs, unlock.unlock, pin.auth.clone()),
            None => self.client.verify(record.blobs, pin.auth.clone()),
        }
    }

    fn make(
        &self,
        uid: u32,
        gesture: &Gesture,
        rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError> {
        let record = self.record(uid)?;
        match gesture {
            Gesture::Pin(pin) => self.client.make_credential(
                record.blobs.clone(),
                record.unlock.as_ref().map(|unlock| unlock.unlock.clone()),
                pin.auth.clone(),
                None,
                rp_id_hash,
            ),
            Gesture::Match => {
                let Some((unlock, agent)) = self.openable(&record) else {
                    return Ok(None);
                };
                self.client.make_credential_by_match(
                    record.blobs.clone(),
                    unlock.clone(),
                    agent.blobs.clone(),
                    agent.password(),
                    None,
                    rp_id_hash,
                )
            }
        }
    }

    fn sign(
        &self,
        uid: u32,
        gesture: &Gesture,
        site_key: Blobs,
        key: Blobs,
        rp_id_hash: [u8; 32],
        digest: [u8; 32],
    ) -> Result<Option<[u8; 64]>, ClientError> {
        let record = self.record(uid)?;
        match gesture {
            Gesture::Pin(pin) => self.client.sign_with_credential(
                record.blobs.clone(),
                record.unlock.as_ref().map(|unlock| unlock.unlock.clone()),
                pin.auth.clone(),
                site_key,
                key,
                rp_id_hash,
                digest,
            ),
            Gesture::Match => {
                let Some((unlock, agent)) = self.openable(&record) else {
                    return Ok(None);
                };
                self.client.sign_with_credential_by_match(
                    record.blobs.clone(),
                    unlock.clone(),
                    agent.blobs.clone(),
                    agent.password(),
                    site_key,
                    key,
                    rp_id_hash,
                    digest,
                )
            }
        }
    }
}

/// What the merged policy says about a user's passkeys for one relying party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// Which provider serves them (ADR-0018).
    pub provider: RpProvider,
    /// How many methods must succeed for one use.
    pub methods: u32,
    /// Whether the person is reminded to make a second passkey elsewhere when one is made.
    pub remind_second: bool,
}

impl Route {
    /// The route of `rp_id` under `policy`. The number of methods is the larger one of the context
    /// `session` and of the relying party
    /// (`the_stricter_of_session_and_website_decides_how_many_methods_a_passkey_needs`).
    #[must_use]
    pub fn of(policy: &Policy, rp_id: &str) -> Self {
        let decision = policy.decision_for(rp_id);
        Self {
            provider: decision.provider,
            methods: decision.factors.max(policy.methods_for("session").factors),
            remind_second: decision.require_second_credential,
        }
    }
}

/// The route of a relying party for a uid, from the user's merged policy.
pub type Routing = Arc<dyn Fn(u32, &str) -> Route + Send + Sync>;

/// The back end that serves the passkeys of the TPM and the portable ones.
pub struct PasskeyBackend {
    /// The provider calls.
    keys: Arc<dyn PasskeyKeys>,
    /// The gesture check.
    presence: Arc<dyn Presence>,
    /// The routing policy.
    routing: Routing,
    /// Where each ceremony is recorded.
    audit: Arc<Audit>,
    /// The resident passkeys; without it the back end serves non-resident passkeys only.
    index: Option<Arc<CredentialIndex>>,
    /// The portable passkeys; without them a website routed to KeePassXC finds none.
    portable: Option<Arc<dyn PortableKeys>>,
    /// What each user refused just now.
    refusals: Refusals,
}

/// The fields of one request, read once.
struct Request {
    /// The relying party id.
    rp_id: String,
    /// The client data hash.
    client_data_hash: [u8; 32],
    /// Whether the request asks for user presence; a sign-in without it is a silent probe.
    up: bool,
    /// Whether the request asks for user verification.
    uv: bool,
    /// The allow list of a sign-in.
    allow_list: Vec<Vec<u8>>,
    /// The exclude list of a creation.
    exclude_list: Vec<Vec<u8>>,
    /// The algorithms a creation offers.
    algorithms: Vec<i64>,
    /// Whether a creation asks for a resident passkey.
    rk: bool,
    /// The user handle of a creation.
    user_id: Vec<u8>,
    /// The account name of a creation.
    user_name: Option<String>,
    /// The display name of a creation.
    user_display_name: Option<String>,
}

/// The value of field `name`, or `None` when it is missing or of another type.
fn field<T: TryFrom<OwnedVariant>>(params: &Fields, name: &str) -> Option<T> {
    T::try_from(params.get(name)?.try_clone().ok()?).ok()
}

impl Request {
    /// Reads the fields `check_params` has already checked.
    fn read(params: &Fields) -> Result<Self, ApiError> {
        let rp_id: String = field(params, "rp_id").ok_or(ApiError::InvalidArgument)?;
        let hash: Vec<u8> = field(params, "client_data_hash").ok_or(ApiError::InvalidArgument)?;
        let client_data_hash = hash.try_into().map_err(|_| ApiError::InvalidArgument)?;
        Ok(Self {
            rp_id,
            client_data_hash,
            up: field(params, "up").unwrap_or(true),
            uv: field(params, "uv").unwrap_or(false),
            allow_list: field(params, "allow_list").unwrap_or_default(),
            exclude_list: field(params, "exclude_list").unwrap_or_default(),
            algorithms: field(params, "algorithms").unwrap_or_default(),
            rk: field(params, "rk").unwrap_or(false),
            user_id: field(params, "user_id").unwrap_or_default(),
            user_name: field(params, "user_name"),
            user_display_name: field(params, "user_display_name"),
        })
    }
}

/// An answer that carries only a status.
fn status(status: u8) -> Answer {
    (status, Fields::new())
}

/// What the person sees of a portable passkey when they pick an account. KeePassXC keeps one name for a
/// passkey and no display name (ADR-0035, amendment of 2026-12-23).
fn account_of(passkey: Named) -> Account {
    Account {
        name: passkey.user_name,
        display_name: String::new(),
        created_at: passkey.created_at,
    }
}

/// The answer to a silent probe for the passkey `id`, which is known: no flag, and a signature that
/// verifies under no key.
fn known_to_a_probe(id: Vec<u8>, rp_hash: &[u8; 32]) -> Answer {
    let mut fields = Fields::new();
    fields.insert("credential_id".into(), variant(id));
    fields.insert(
        "auth_data".into(),
        variant(assertion_auth_data(rp_hash, 0).to_vec()),
    );
    fields.insert("signature".into(), variant(der_signature(&NEVER_VERIFIES)));
    (ctap_status::OK, fields)
}

/// `value` as a field of an answer.
fn variant<T>(value: T) -> OwnedVariant
where
    zbus::Variant<'static>: From<T>,
{
    // Bytes, text, flags and maps of them always convert; an empty field would be refused by
    // the helper's encoder.
    OwnedVariant::try_from(zbus::Variant::from(value)).unwrap_or_else(|_| OwnedVariant::from(false))
}

impl PasskeyBackend {
    /// A back end over `keys`, asking `presence` for each gesture, routing with `routing` and
    /// recording to `audit`.
    pub fn new(
        keys: Arc<dyn PasskeyKeys>,
        presence: Arc<dyn Presence>,
        routing: Routing,
        audit: Arc<Audit>,
    ) -> Self {
        Self {
            keys,
            presence,
            routing,
            audit,
            index: None,
            portable: None,
            refusals: Refusals::default(),
        }
    }

    /// The answer to `request` when nobody approved it: the person, the policy or the prompt refused.
    /// The same request is not asked again (`a_refused_request_that_is_repeated_is_not_asked_again`).
    /// Not for a wrong PIN, which the person may try again.
    fn refuse(&self, uid: u32, command: Command, request: &Request) -> Answer {
        self.refusals
            .note(uid, command, request.client_data_hash, Instant::now());
        status(OPERATION_DENIED)
    }

    /// The same back end, keeping resident passkeys in `index`.
    #[must_use]
    pub fn with_index(mut self, index: Arc<CredentialIndex>) -> Self {
        self.index = Some(index);
        self
    }

    /// The same back end, serving the portable passkeys `portable` for the websites routed to KeePassXC.
    #[must_use]
    pub fn with_portable(mut self, portable: Arc<dyn PortableKeys>) -> Self {
        self.portable = Some(portable);
        self
    }

    /// The sign-in candidates of `request`, before any prompt.
    ///
    /// With an allow list: each self-contained ID this Agent made for this relying party, and
    /// each ID the index holds for it, at most [`MAX_ALLOW_TRIES`]. Without one: all the index's
    /// records for the relying party, newest first, of which the person picks one. An index that
    /// cannot be trusted gives `Err`.
    fn candidates(
        &self,
        uid: u32,
        request: &Request,
        rp_hash: &[u8; 32],
    ) -> Result<Vec<Candidate>, IndexError> {
        if request.allow_list.is_empty() {
            let Some(index) = &self.index else {
                return Ok(Vec::new());
            };
            let records = index.for_rp(uid, rp_hash)?;
            return Ok(records.into_iter().map(Candidate::Resident).collect());
        }
        let root = self.keys.root_public(uid);
        let mut found = Vec::new();
        for id in &request.allow_list {
            if found.len() == MAX_ALLOW_TRIES {
                break;
            }
            let own = root
                .as_deref()
                .and_then(|root| own_credential_id(root, rp_hash, id));
            if let Some((site_key, key)) = own {
                found.push(Candidate::Blob {
                    id: id.clone(),
                    site_key,
                    key,
                });
            } else if let Some(index) = &self.index {
                if let Some(record) = index.by_id(uid, id)? {
                    if &record.rp_id_hash == rp_hash {
                        found.push(Candidate::Resident(record));
                    }
                }
            }
        }
        Ok(found)
    }

    /// Whether the exclude list of a creation names a passkey the user has here for this relying
    /// party: a self-contained ID this Agent made, or an ID the index holds. An index that cannot
    /// be trusted gives `Err`.
    fn excluded(
        &self,
        uid: u32,
        request: &Request,
        rp_hash: &[u8; 32],
    ) -> Result<bool, IndexError> {
        if request.exclude_list.is_empty() {
            return Ok(false);
        }
        let root = self.keys.root_public(uid);
        let mut known = false;
        // The whole list, so an index that cannot be trusted is found whatever the order.
        for id in &request.exclude_list {
            known |= root
                .as_deref()
                .is_some_and(|root| own_credential_id(root, rp_hash, id).is_some());
            if let Some(index) = &self.index {
                known |= index
                    .by_id(uid, id)?
                    .is_some_and(|record| &record.rp_id_hash == rp_hash);
            }
        }
        Ok(known)
    }

    /// Answers a silent probe: whether a candidate of its allow list is known, without a prompt
    /// and without the key.
    fn silent_probe(&self, uid: u32, request: &Request, rp_hash: &[u8; 32]) -> Answer {
        // Without an allow list the answer would tell, with no gesture, that the user has a
        // passkey for this website.
        if request.allow_list.is_empty() {
            return status(ctap_status::NO_CREDENTIALS);
        }
        let known = match self.candidates(uid, request, rp_hash) {
            Ok(found) => found.into_iter().next(),
            Err(_) => None,
        };
        let Some(candidate) = known else {
            return status(ctap_status::NO_CREDENTIALS);
        };
        known_to_a_probe(candidate.id(), rp_hash)
    }

    /// Settles the PIN of `gesture`, if it is one, and returns `answer`. `opened` says whether the gesture
    /// opened the root key; when no key operation told, the PIN is checked on its own. Nothing but
    /// "denied" leaves here before the TPM has accepted the PIN.
    fn settled(&self, uid: u32, gesture: Gesture, answer: Answer, opened: Option<bool>) -> Answer {
        match gesture {
            Gesture::Match => answer,
            Gesture::Pin(pin) => {
                let right = opened.or_else(|| self.keys.pin_opens(uid, &pin).ok());
                if pin.settle(right) {
                    answer
                } else {
                    status(OPERATION_DENIED)
                }
            }
        }
    }

    /// Answers a creation at a website routed to KeePassXC, for which the policy asks for `methods`
    /// methods. The window shows `notices` while it asks.
    #[allow(clippy::too_many_arguments)] // one request, told apart from what the policy adds to it
    fn portable_creation(
        &self,
        uid: u32,
        request: &Request,
        rp_hash: &[u8; 32],
        methods: u32,
        notices: &[&'static str],
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Answer {
        // Without a file there is nowhere to make it, and the TPM is never used in its place.
        let Some(portable) = self.portable.as_ref().filter(|p| p.has_file(uid)) else {
            return status(NOT_ALLOWED);
        };
        if methods > 1 {
            return self.refuse(uid, Command::MakeCredential, request);
        }
        if !request.algorithms.contains(&ES256) {
            return status(UNSUPPORTED_ALGORITHM);
        }
        let listed = portable.listed(uid, rp_hash);
        let excluded = request
            .exclude_list
            .iter()
            .any(|id| listed.iter().any(|named| &named.credential_id == id));
        waiting();
        let asked = self
            .presence
            .ask_noting(uid, &request.rp_id, notices, cancel);
        let gesture = match asked {
            Ok(gesture) => gesture,
            Err(NoGesture::Refused) => {
                return self.refuse(uid, Command::MakeCredential, request);
            }
            Err(NoGesture::Cancelled) => return status(ctap_status::KEEPALIVE_CANCEL),
        };
        if excluded {
            return self.settled(uid, gesture, status(CREDENTIAL_EXCLUDED), None);
        }
        let new = NewPasskey {
            rp_id: &request.rp_id,
            user_id: &request.user_id,
            user_name: request.user_name.as_deref().unwrap_or_default(),
        };
        let (answer, opened) = match portable.make(uid, &gesture, &new) {
            Ok(made) => {
                // The bridge makes every passkey with both flags set: it may be copied, and counts as copied.
                let verified = if request.uv { FLAG_UV } else { 0 };
                let flags = FLAG_UP | verified | FLAG_BE | FLAG_BS;
                match creation_auth_data(rp_hash, flags, &made.credential_id, &made.public_key) {
                    Some(auth_data) => {
                        let mut fields = Fields::new();
                        fields.insert("fmt".into(), variant("none"));
                        fields.insert("auth_data".into(), variant(auth_data));
                        ((ctap_status::OK, fields), Some(true))
                    }
                    None => (status(OPERATION_DENIED), Some(true)),
                }
            }
            Err(NoSignature::NotOpened) => (status(OPERATION_DENIED), Some(false)),
            Err(NoSignature::Gone) => (status(NOT_ALLOWED), Some(true)),
            Err(NoSignature::Failed { opened }) => {
                (status(OPERATION_DENIED), opened.then_some(true))
            }
        };
        self.settled(uid, gesture, answer, opened)
    }

    /// Answers a sign-in at a website routed to KeePassXC, for which the policy asks for `methods` methods.
    fn portable_sign_in(
        &self,
        uid: u32,
        request: &Request,
        rp_hash: &[u8; 32],
        methods: u32,
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Answer {
        let Some(portable) = &self.portable else {
            return status(ctap_status::NO_CREDENTIALS);
        };
        // From the list alone: nobody has proved who they are yet.
        let mut listed = portable.listed(uid, rp_hash);
        let mut ids: Vec<Vec<u8>> = if request.allow_list.is_empty() {
            let every = listed.iter();
            every.map(|named| named.credential_id.clone()).collect()
        } else {
            let mut allowed = request.allow_list.clone();
            allowed.retain(|id| listed.iter().any(|named| &named.credential_id == id));
            allowed.truncate(MAX_ALLOW_TRIES);
            allowed
        };
        let Some(first) = ids.first() else {
            return status(ctap_status::NO_CREDENTIALS);
        };
        if !request.up {
            // Without an allow list the answer would tell that there is a passkey for this website.
            return if request.allow_list.is_empty() {
                status(ctap_status::NO_CREDENTIALS)
            } else {
                known_to_a_probe(first.clone(), rp_hash)
            };
        }
        // A request takes one gesture. It never stands for the two the policy asks for.
        if methods > 1 {
            return self.refuse(uid, Command::GetAssertion, request);
        }
        waiting();
        // With several passkeys and no allow list the person picks one first, and it alone goes further.
        let asked = if request.allow_list.is_empty() && ids.len() > 1 {
            let accounts: Vec<Account> = listed.drain(..).map(account_of).collect();
            self.presence
                .ask_which(uid, &request.rp_id, &accounts, cancel)
                .and_then(|(gesture, picked)| {
                    if picked >= ids.len() {
                        return Err(NoGesture::Refused);
                    }
                    ids = vec![ids.swap_remove(picked)];
                    Ok(gesture)
                })
        } else {
            self.presence.ask(uid, &request.rp_id, cancel)
        };
        let gesture = match asked {
            Ok(gesture) => gesture,
            Err(NoGesture::Refused) => {
                return self.refuse(uid, Command::GetAssertion, request);
            }
            Err(NoGesture::Cancelled) => return status(ctap_status::KEEPALIVE_CANCEL),
        };
        let verified = if request.uv { FLAG_UV } else { 0 };
        let sign_in = SignIn {
            rp_id: &request.rp_id,
            ids: &ids,
            flags: FLAG_UP | verified,
            client_data_hash: &request.client_data_hash,
        };
        let (answer, opened) = match portable.sign(uid, &gesture, &sign_in) {
            Ok(signed) => {
                let mut fields = Fields::new();
                fields.insert("credential_id".into(), variant(signed.credential_id));
                fields.insert("auth_data".into(), variant(signed.auth_data));
                fields.insert("signature".into(), variant(signed.signature));
                // The names only when this request verified the user, as for a passkey in the TPM.
                if !signed.user_id.is_empty() {
                    fields.insert("user_id".into(), variant(signed.user_id));
                    if request.uv && !signed.user_name.is_empty() {
                        fields.insert("user_name".into(), variant(signed.user_name));
                    }
                }
                ((ctap_status::OK, fields), Some(true))
            }
            Err(NoSignature::NotOpened) => (status(OPERATION_DENIED), Some(false)),
            Err(NoSignature::Gone) => (status(ctap_status::NO_CREDENTIALS), Some(true)),
            Err(NoSignature::Failed { opened }) => {
                (status(OPERATION_DENIED), opened.then_some(true))
            }
        };
        self.settled(uid, gesture, answer, opened)
    }

    /// Answers one ceremony; the caller records it. The window shows `notices` while it asks.
    #[allow(clippy::too_many_arguments)] // one request, told apart from what the policy adds to it
    fn ceremony(
        &self,
        command: Command,
        notices: &[&'static str],
        uid: u32,
        request: &Request,
        rp_hash: [u8; 32],
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Answer {
        let mut excluded = false;
        // 2. The candidates, before any prompt.
        let mut candidates = match command {
            Command::GetAssertion => match self.candidates(uid, request, &rp_hash) {
                Ok(found) if !found.is_empty() => found,
                // None, or an index that cannot be trusted: never a fallback.
                Ok(_) | Err(_) => return status(ctap_status::NO_CREDENTIALS),
            },
            Command::MakeCredential => {
                if !request.algorithms.contains(&ES256) {
                    return status(UNSUPPORTED_ALGORITHM);
                }
                if request.rk {
                    // Refused before the prompt, so no key is made that cannot be kept.
                    match &self.index {
                        None => return status(UNSUPPORTED_OPTION),
                        Some(index) if index.for_rp(uid, &rp_hash).is_err() => {
                            return status(ERR_OTHER);
                        }
                        Some(_) => {}
                    }
                }
                excluded = match self.excluded(uid, request, &rp_hash) {
                    Ok(excluded) => excluded,
                    Err(_) => return status(ERR_OTHER),
                };
                Vec::new()
            }
        };
        // 3. One gesture, after the request is announced as waiting. With several passkeys and no
        // allow list the person picks one first, and it alone goes further.
        waiting();
        let asked = if request.allow_list.is_empty() && candidates.len() > 1 {
            let accounts: Vec<Account> = candidates.iter().map(Candidate::account).collect();
            self.presence
                .ask_which(uid, &request.rp_id, &accounts, cancel)
                .and_then(|(gesture, picked)| {
                    if picked >= candidates.len() {
                        return Err(NoGesture::Refused);
                    }
                    candidates = vec![candidates.swap_remove(picked)];
                    Ok(gesture)
                })
        } else {
            self.presence
                .ask_noting(uid, &request.rp_id, notices, cancel)
        };
        let gesture = match asked {
            Ok(gesture) => gesture,
            Err(NoGesture::Refused) => return self.refuse(uid, command, request),
            Err(NoGesture::Cancelled) => return status(ctap_status::KEEPALIVE_CANCEL),
        };
        let (answer, opened) = if excluded {
            (status(CREDENTIAL_EXCLUDED), None)
        } else {
            self.use_key(command, uid, request, rp_hash, &gesture, candidates)
        };
        self.settled(uid, gesture, answer, opened)
    }

    /// Makes the passkey `request` asks for, or signs with the first of `candidates` that can.
    /// Returns the answer, and whether the gesture opened the root key: `None` when no key
    /// operation told.
    fn use_key(
        &self,
        command: Command,
        uid: u32,
        request: &Request,
        rp_hash: [u8; 32],
        gesture: &Gesture,
        candidates: Vec<Candidate>,
    ) -> (Answer, Option<bool>) {
        // 5. `Gesture` has only verifying gestures, so `UV` follows the request.
        let flags = if request.uv {
            FLAG_UP | FLAG_UV
        } else {
            FLAG_UP
        };
        // 4. The key.
        match command {
            Command::MakeCredential => {
                // Read before the key is made, so none is made whose ID cannot be written.
                let Some(root) = self.keys.root_public(uid) else {
                    return (status(OPERATION_DENIED), None);
                };
                let made = match self.keys.make(uid, gesture, rp_hash) {
                    Ok(Some(made)) => made,
                    Ok(None) => return (status(OPERATION_DENIED), Some(false)),
                    Err(_) => return (status(OPERATION_DENIED), None),
                };
                let id = if request.rk {
                    match self.keep(uid, request, rp_hash, &made) {
                        Ok(id) => id,
                        Err(code) => return (status(code), Some(true)),
                    }
                } else {
                    let Some(id) = encode_credential_id(&root, &rp_hash, &made.site_key, &made.key)
                    else {
                        return (status(OPERATION_DENIED), Some(true));
                    };
                    id
                };
                let Some(auth_data) = creation_auth_data(&rp_hash, flags, &id, &made.public) else {
                    return (status(OPERATION_DENIED), Some(true));
                };
                let mut fields = Fields::new();
                fields.insert("fmt".into(), variant("none"));
                fields.insert("auth_data".into(), variant(auth_data));
                ((ctap_status::OK, fields), Some(true))
            }
            Command::GetAssertion => {
                let auth_data = assertion_auth_data(&rp_hash, flags);
                let digest = signed_digest(&auth_data, &request.client_data_hash);
                for candidate in candidates {
                    let (site_key, key) = candidate.blobs();
                    match self.keys.sign(uid, gesture, site_key, key, rp_hash, digest) {
                        Ok(Some(rs)) => {
                            let mut fields = Fields::new();
                            fields.insert("credential_id".into(), variant(candidate.id()));
                            fields.insert("auth_data".into(), variant(auth_data.to_vec()));
                            fields.insert("signature".into(), variant(der_signature(&rs)));
                            if let Candidate::Resident(record) = candidate {
                                user_fields(&mut fields, record, flags & FLAG_UV != 0);
                            }
                            return ((ctap_status::OK, fields), Some(true));
                        }
                        // A wrong PIN or a closed window ends the request: one gesture each.
                        Ok(None) => return (status(OPERATION_DENIED), Some(false)),
                        Err(ClientError::Locked) => return (status(OPERATION_DENIED), None),
                        // A key of another relying party, or one the TPM does not open.
                        Err(ClientError::Failed) => {}
                    }
                }
                (status(ctap_status::NO_CREDENTIALS), None)
            }
        }
    }
}

impl PasskeyBackend {
    /// Keeps a resident passkey just made: a record with a new handle. Returns its credential ID,
    /// or the CTAP2 status of the refusal.
    fn keep(
        &self,
        uid: u32,
        request: &Request,
        rp_hash: [u8; 32],
        made: &MadeCredential,
    ) -> Result<Vec<u8>, u8> {
        let index = self.index.as_ref().ok_or(UNSUPPORTED_OPTION)?;
        let handle = credindex::new_handle().map_err(|_| ERR_OTHER)?;
        let record = Record {
            handle,
            rp_id: request.rp_id.clone(),
            rp_id_hash: rp_hash,
            user_id: request.user_id.clone(),
            user_name: request.user_name.clone(),
            user_display_name: request.user_display_name.clone(),
            provider: "tpm".into(),
            created_at: now_unix(),
            site_key: made.site_key.clone(),
            key: made.key.clone(),
        };
        match index.put(uid, record) {
            Ok(()) => Ok(credindex::resident_id(&handle)),
            Err(IndexError::Full) => Err(KEY_STORE_FULL),
            Err(_) => Err(ERR_OTHER),
        }
    }
}

/// A credential a sign-in may use.
enum Candidate {
    /// A self-contained credential ID and the blobs it carries.
    Blob {
        /// The credential ID as the site sent it.
        id: Vec<u8>,
        /// The site key.
        site_key: Blobs,
        /// The passkey key.
        key: Blobs,
    },
    /// A resident passkey from the index.
    Resident(Record),
}

impl Candidate {
    /// The credential ID the answer names.
    fn id(&self) -> Vec<u8> {
        match self {
            Self::Blob { id, .. } => id.clone(),
            Self::Resident(record) => credindex::resident_id(&record.handle),
        }
    }

    /// What the person sees of it when they pick an account. A self-contained ID carries no name.
    fn account(&self) -> Account {
        match self {
            Self::Blob { .. } => Account {
                name: String::new(),
                display_name: String::new(),
                created_at: 0,
            },
            Self::Resident(record) => Account {
                name: record.user_name.clone().unwrap_or_default(),
                display_name: record.user_display_name.clone().unwrap_or_default(),
                created_at: record.created_at,
            },
        }
    }

    /// The site key and the passkey key.
    fn blobs(&self) -> (Blobs, Blobs) {
        match self {
            Self::Blob { site_key, key, .. } => (site_key.clone(), key.clone()),
            Self::Resident(record) => (record.site_key.clone(), record.key.clone()),
        }
    }
}

/// Adds the user of a resident passkey to an answer: the user id always (CTAP 2.2, section
/// 6.2.2), the names only when this request verified the user.
fn user_fields(fields: &mut Fields, record: Record, verified: bool) {
    fields.insert("user_id".into(), variant(record.user_id));
    if verified {
        if let Some(name) = record.user_name {
            fields.insert("user_name".into(), variant(name));
        }
        if let Some(name) = record.user_display_name {
            fields.insert("user_display_name".into(), variant(name));
        }
    }
}

impl CtapBackend for PasskeyBackend {
    fn get_info(&self, uid: u32) -> Fields {
        let uv = self.presence.can_verify(uid);
        let mut info = Fields::new();
        info.insert("uv".into(), OwnedVariant::from(uv));
        let rk = self.index.is_some();
        info.insert("rk".into(), OwnedVariant::from(rk));
        // The helper encodes `options`; `uv` and `rk` above are the same values.
        let options: HashMap<String, bool> =
            HashMap::from([("uv".to_string(), uv), ("rk".to_string(), rk)]);
        info.insert("options".into(), variant(options));
        info.insert("versions".into(), variant(vec!["FIDO_2_0".to_string()]));
        info.insert("aaguid".into(), variant(vec![0_u8; 16]));
        info
    }

    fn answer(
        &self,
        command: Command,
        uid: u32,
        params: &Fields,
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Result<Answer, ApiError> {
        let request = Request::read(params)?;
        let rp_hash = rp_id_hash(&request.rp_id);
        let mut prefix = [0; 8];
        prefix.copy_from_slice(&rp_hash[..8]);
        let selection = command == Command::MakeCredential
            && SELECTION_PROBES.contains(&request.rp_id.as_str());
        if selection {
            let answer = status(OPERATION_DENIED);
            self.audit
                .record(Event::passkey(uid, command, answer.0, "tpm", prefix));
            return Ok(answer);
        }
        // 1. Routing, before any prompt or key call.
        let route = (self.routing)(uid, &request.rp_id);
        // Firefox sends a refused request again (#738).
        let hash = &request.client_data_hash;
        if self.refusals.repeats(uid, command, hash, Instant::now()) {
            let provider = match route.provider {
                RpProvider::Keepassxc => "keepassxc",
                RpProvider::Tpm | RpProvider::Any => "tpm",
            };
            self.audit
                .record(Event::passkey(uid, command, NOT_ALLOWED, provider, prefix));
            return Ok(status(NOT_ALLOWED));
        }
        // Before the gesture, and also when the exclude list will end the creation: the window tells
        // nothing about what is known here.
        let notices: &[&'static str] = if command == Command::MakeCredential && route.remind_second
        {
            &[passkey_notice::SECOND_PASSKEY]
        } else {
            &[]
        };
        let answer = match route.provider {
            RpProvider::Keepassxc => {
                let answer = match command {
                    Command::MakeCredential => self.portable_creation(
                        uid,
                        &request,
                        &rp_hash,
                        route.methods,
                        notices,
                        cancel,
                        waiting,
                    ),
                    Command::GetAssertion => self.portable_sign_in(
                        uid,
                        &request,
                        &rp_hash,
                        route.methods,
                        cancel,
                        waiting,
                    ),
                };
                if command == Command::GetAssertion && !request.up && answer.0 == ctap_status::OK {
                    // No key was used: a record would read as a sign-in.
                    return Ok(answer);
                }
                self.audit
                    .record(Event::passkey(uid, command, answer.0, "keepassxc", prefix));
                return Ok(answer);
            }
            RpProvider::Tpm | RpProvider::Any
                if command == Command::GetAssertion && !request.up =>
            {
                let answer = self.silent_probe(uid, &request, &rp_hash);
                if answer.0 == ctap_status::OK {
                    // No key was used: a record would read as a sign-in.
                    return Ok(answer);
                }
                answer
            }
            // A request takes one gesture. It never stands for the two the policy asks for.
            RpProvider::Tpm | RpProvider::Any if route.methods > 1 => {
                self.refuse(uid, command, &request)
            }
            RpProvider::Tpm | RpProvider::Any => {
                self.ceremony(command, notices, uid, &request, rp_hash, cancel, waiting)
            }
        };
        self.audit
            .record(Event::passkey(uid, command, answer.0, "tpm", prefix));
        Ok(answer)
    }
}
