//! The Agent's passkey back end: non-resident passkeys from the TPM provider, behind a presence
//! check (#587, part 4 of #580; ADR-0033, decision 5; decision #590, option A).
//!
//! In plain words: a browser asks the virtual security key to create a passkey or to sign in with
//! one. The Agent has already checked who asks and which fields the request carries
//! (`bus/ctap.rs`). This back end answers it:
//!
//! 1. **Routing** (ADR-0018). The merged policy says which provider serves the relying party. A
//!    relying party routed to KeePassXC is refused for now, without a prompt and without a key
//!    call (`a_keepassxc_route_is_refused_without_a_prompt_or_a_key_call`).
//! 2. **Allow list.** A sign-in names the credential IDs the site knows. Only IDs this Agent can
//!    decode go further; with none left the answer is "no credentials", without a prompt
//!    (`an_allow_list_with_no_decodable_id_is_0x2e_without_a_prompt`).
//! 3. **One gesture.** The back end says that the request waits for the user, then asks the
//!    [`Presence`] check for one gesture (`waiting_is_called_before_the_presence_check`). No
//!    gesture, no key call (`signature_without_a_sensor_gesture_is_refused_when_policy_requires_it`).
//!    Until the confined prompt (#175) exists, the production check is [`NoPrompt`]: it refuses
//!    every request and `getInfo` offers no user verification
//!    (`no_prompt_advertises_no_uv_and_refuses_every_ceremony`).
//! 4. **The key.** The TPM provider makes the passkey key, or signs with it ([`TpmKeys`]). The
//!    credential ID is the provider's self-contained blob, so the Agent keeps no state. A sign-in
//!    tries at most [`MAX_ALLOW_TRIES`] IDs and stops at the first that signs
//!    (`assertion_tries_at_most_eight_ids_and_stops_at_the_first_signature`).
//! 5. **Flags.** `UV` is set only when the request asked for it and this request's gesture
//!    verified the user (`uv_flag_is_set_only_after_verification_for_this_request`).
//! 6. **Audit.** One record per ceremony, with the first 8 bytes of the relying party's hash and
//!    never its name (`the_audit_record_carries_the_rp_hash_prefix_and_no_rp_text`).
//!
//! Every failure is a refusal (invariant 3): a missing PIN record, a closed window, a provider
//! error or a TPM in lockout never falls back to anything.
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)): it answers the `Ctap*` members. The model has no Agent component for the CTAP back end yet (ADR-0033, point 8; drift noted in #592).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use linuxhello_dbus::ctap_status;
use linuxhello_tpm_provider::client::{ClientError, TpmClient};
use linuxhello_tpm_provider::wire::{Auth, Blobs, MadeCredential, Unlock};
use zbus::OwnedVariant;

use crate::agentkey::AgentKey;
use crate::api::ApiError;
use crate::audit::{Audit, Event};
use crate::bus::ctap::{Answer, Cancel, Command, CtapBackend, Fields};
use crate::pinrecord::{PinRecord, PinRecordStore};
use crate::policy::schema::RpProvider;
use crate::webauthn::{
    assertion_auth_data, creation_auth_data, decode_credential_id, der_signature,
    encode_credential_id, rp_id_hash, signed_digest, FLAG_UP, FLAG_UV,
};

#[cfg(test)]
mod tests;

/// CTAP2 status: the user did not give the gesture, or the authenticator refused it.
pub const OPERATION_DENIED: u8 = 0x27;
/// CTAP2 status: the request is not allowed.
pub const NOT_ALLOWED: u8 = 0x30;
/// CTAP2 status: none of the offered algorithms is supported.
pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;

/// The most credential IDs of one allow list that reach the provider: at most this many refusals
/// per request.
pub const MAX_ALLOW_TRIES: usize = 8;

/// COSE algorithm ES256, the only one the TPM passkey key has.
const ES256: i32 = -7;

/// What the user did for this one request.
pub enum Gesture {
    /// The user entered the PIN: the stretched PIN, the root key's authorisation.
    Pin(Auth),
    /// A fingerprint or face match, within the user's open unlock window (ADR-0029).
    Match,
}

/// Why there is no gesture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoGesture {
    /// The user, the policy or the prompt refused.
    Refused,
    /// The request was cancelled while it waited.
    Cancelled,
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
}

/// The presence check until the confined prompt (#175): it cannot verify and refuses every
/// request, so no browser gets a passkey yet.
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
    /// The Agent's TPM key A; without it a match gesture opens nothing.
    agent: Option<Arc<AgentKey>>,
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
        Self {
            agent: Some(agent),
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
        let agent = self.agent.as_deref()?;
        (agent.blobs.public == unlock.agent_public).then_some((&unlock.unlock, agent))
    }
}

impl PasskeyKeys for TpmKeys {
    fn make(
        &self,
        uid: u32,
        gesture: &Gesture,
        rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError> {
        let record = self.record(uid)?;
        match gesture {
            Gesture::Pin(auth) => self.client.make_credential(
                record.blobs.clone(),
                record.unlock.as_ref().map(|unlock| unlock.unlock.clone()),
                auth.clone(),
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
            Gesture::Pin(auth) => self.client.sign_with_credential(
                record.blobs.clone(),
                record.unlock.as_ref().map(|unlock| unlock.unlock.clone()),
                auth.clone(),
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

/// Which provider the merged policy routes `rp_id` to for `uid` (ADR-0018).
pub type Routing = Arc<dyn Fn(u32, &str) -> RpProvider + Send + Sync>;

/// The back end that serves non-resident TPM passkeys.
pub struct PasskeyBackend {
    /// The provider calls.
    keys: Arc<dyn PasskeyKeys>,
    /// The gesture check.
    presence: Arc<dyn Presence>,
    /// The routing policy.
    routing: Routing,
    /// Where each ceremony is recorded.
    audit: Arc<Audit>,
}

/// The fields of one request, read once.
struct Request {
    /// The relying party id.
    rp_id: String,
    /// The client data hash.
    client_data_hash: [u8; 32],
    /// Whether the request asks for user verification.
    uv: bool,
    /// The allow list of a sign-in.
    allow_list: Vec<Vec<u8>>,
    /// The algorithms a creation offers.
    algorithms: Vec<i32>,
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
            uv: field(params, "user_verification").unwrap_or(false),
            allow_list: field(params, "allow_list").unwrap_or_default(),
            algorithms: field(params, "algorithms").unwrap_or_default(),
        })
    }
}

/// An answer that carries only a status.
fn status(status: u8) -> Answer {
    (status, Fields::new())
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
        }
    }

    /// Answers one ceremony; the caller records it.
    fn ceremony(
        &self,
        command: Command,
        uid: u32,
        request: &Request,
        rp_hash: [u8; 32],
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Answer {
        // 2. The allow list: only IDs this Agent can decode, before any prompt.
        let ids: Vec<(&Vec<u8>, (Blobs, Blobs))> = request
            .allow_list
            .iter()
            .filter_map(|id| decode_credential_id(id).map(|blobs| (id, blobs)))
            .take(MAX_ALLOW_TRIES)
            .collect();
        match command {
            Command::GetAssertion if ids.is_empty() => {
                return status(ctap_status::NO_CREDENTIALS);
            }
            Command::MakeCredential if !request.algorithms.contains(&ES256) => {
                return status(UNSUPPORTED_ALGORITHM);
            }
            _ => {}
        }
        // 3. One gesture, after the request is announced as waiting.
        waiting();
        let gesture = match self.presence.ask(uid, &request.rp_id, cancel) {
            Ok(gesture) => gesture,
            Err(NoGesture::Refused) => return status(OPERATION_DENIED),
            Err(NoGesture::Cancelled) => return status(ctap_status::KEEPALIVE_CANCEL),
        };
        // 5. `Gesture` has only verifying gestures, so `UV` follows the request.
        let flags = if request.uv {
            FLAG_UP | FLAG_UV
        } else {
            FLAG_UP
        };
        // 4. The key.
        match command {
            Command::MakeCredential => match self.keys.make(uid, &gesture, rp_hash) {
                Ok(Some(made)) => {
                    let Some(id) = encode_credential_id(&made.site_key, &made.key) else {
                        return status(OPERATION_DENIED);
                    };
                    let Some(auth_data) = creation_auth_data(&rp_hash, flags, &id, &made.public)
                    else {
                        return status(OPERATION_DENIED);
                    };
                    let mut fields = Fields::new();
                    fields.insert("fmt".into(), variant("none"));
                    fields.insert("auth_data".into(), variant(auth_data));
                    (ctap_status::OK, fields)
                }
                Ok(None) | Err(_) => status(OPERATION_DENIED),
            },
            Command::GetAssertion => {
                let auth_data = assertion_auth_data(&rp_hash, flags);
                let digest = signed_digest(&auth_data, &request.client_data_hash);
                for (id, (site_key, key)) in ids {
                    match self
                        .keys
                        .sign(uid, &gesture, site_key, key, rp_hash, digest)
                    {
                        Ok(Some(rs)) => {
                            let mut fields = Fields::new();
                            fields.insert("credential_id".into(), variant(id.clone()));
                            fields.insert("auth_data".into(), variant(auth_data.to_vec()));
                            fields.insert("signature".into(), variant(der_signature(&rs)));
                            return (ctap_status::OK, fields);
                        }
                        // A wrong PIN or a closed window ends the request: one gesture each.
                        Ok(None) | Err(ClientError::Locked) => return status(OPERATION_DENIED),
                        // A key of another relying party, or one the TPM does not open.
                        Err(ClientError::Failed) => {}
                    }
                }
                status(ctap_status::NO_CREDENTIALS)
            }
        }
    }
}

impl CtapBackend for PasskeyBackend {
    fn get_info(&self, uid: u32) -> Fields {
        let uv = self.presence.can_verify(uid);
        let mut info = Fields::new();
        info.insert("uv".into(), OwnedVariant::from(uv));
        info.insert("rk".into(), OwnedVariant::from(false));
        // The helper encodes `options`; `uv` and `rk` above are the same values.
        let options: HashMap<String, bool> =
            HashMap::from([("uv".to_string(), uv), ("rk".to_string(), false)]);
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
        // 1. Routing, before any prompt or key call.
        let answer = match (self.routing)(uid, &request.rp_id) {
            RpProvider::Keepassxc => {
                let answer = match command {
                    Command::MakeCredential => status(NOT_ALLOWED),
                    Command::GetAssertion => status(ctap_status::NO_CREDENTIALS),
                };
                self.audit
                    .record(Event::passkey(uid, command, answer.0, "keepassxc", prefix));
                return Ok(answer);
            }
            RpProvider::Tpm | RpProvider::Any => {
                self.ceremony(command, uid, &request, rp_hash, cancel, waiting)
            }
        };
        self.audit
            .record(Event::passkey(uid, command, answer.0, "tpm", prefix));
        Ok(answer)
    }
}
