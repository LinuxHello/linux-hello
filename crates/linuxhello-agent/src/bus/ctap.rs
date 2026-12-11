//! The CTAP2 requests of the uhid helper: who may make them, which fields they may carry, and how a
//! pending request ends (ADR-0033, decisions 2 to 4 and 6; #558). Free of D-Bus, so every rule is
//! tested here; `bus.rs` only passes the caller's uid from the bus and the decoded fields.
//!
//! In plain words: a browser talks to the virtual security key; the helper `linuxhello-ctap` reads
//! the browser's message and calls one typed member of `Agent1` per request. The Agent serves it
//! only when the caller is the helper's account ([`admit`],
//! `ctap_calls_are_refused_from_any_account_but_the_helpers`) and only for a user whose key the
//! Agent holds now (`a_ctap_request_for_a_uid_without_a_key_is_refused`). It checks every field
//! again ([`check_params`], `a_malformed_ctap_field_is_refused`), because the helper's decoder is
//! the only thing between the Agent and bytes from any website. A request ends when the back end
//! answers, when the helper cancels it (`0x2D`, `a_cancelled_ctap_request_ends_its_prompt`) or
//! after [`CTAP_LIMIT`] (`0x2F`).
//!
//! The back end decides what to answer. [`NoProvider`] is the one until the provider and prompt
//! issues: no `uv`, no `rk`, no passkey, and creating one is `Unavailable`.

use std::collections::HashMap;
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use linuxhello_dbus::ctap_status;
use zbus::OwnedVariant;

use crate::api::ApiError;
use crate::vkey::KeyHolders;

/// How long the Agent lets a request wait before it answers `0x2F` (ADR-0033, decision 6).
pub const CTAP_LIMIT: Duration = Duration::from_secs(120);

/// How often a waiting request looks whether it was cancelled.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// The decoded fields of a CTAP2 command or answer, as the `a{sv}` of the bus carries them.
pub type Fields = HashMap<String, OwnedVariant>;

/// The answer to a request: the CTAP2 status byte the browser receives, and the fields of the
/// answer (empty unless the status is `0x00`).
pub type Answer = (u8, Fields);

/// The two CTAP2 commands that wait for the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// `authenticatorMakeCredential`: create a passkey.
    MakeCredential,
    /// `authenticatorGetAssertion`: sign in with a passkey.
    GetAssertion,
}

/// Serves a CTAP2 request only from the helper's account and only for a user whose key the Agent
/// holds (ADR-0033, decisions 2 and 3). `caller` is the uid the bus gives for the caller,
/// `helper` the uid of the account `linuxhello-ctap`; `None` for either refuses.
///
/// # Errors
///
/// [`ApiError::Denied`] when the caller is not the helper's account or no key is held for `uid`.
pub fn admit(
    caller: Option<u32>,
    helper: Option<u32>,
    uid: u32,
    holders: Option<&dyn KeyHolders>,
) -> Result<(), ApiError> {
    match (caller, helper) {
        (Some(caller), Some(helper)) if caller == helper => {}
        _ => return Err(ApiError::Denied),
    }
    if holders.is_some_and(|holders| holders.holds(uid)) {
        Ok(())
    } else {
        Err(ApiError::Denied)
    }
}

/// The most credential ids an `allow_list` or `exclude_list` may name.
const MAX_LIST: usize = 64;
/// The shortest and longest credential id (CTAP 2.2 allows up to 1023 bytes).
const CREDENTIAL_ID: std::ops::RangeInclusive<usize> = 16..=1023;
/// The longest relying party id: the longest DNS name.
const MAX_RP_ID: usize = 253;
/// The longest user handle (WebAuthn: at most 64 bytes).
const MAX_USER_ID: usize = 64;
/// The longest name an authenticator keeps (CTAP 2.2 lets it truncate at 64 bytes).
const MAX_NAME: usize = 64;
/// The most algorithms a request may offer.
const MAX_ALGORITHMS: usize = 16;
/// The most extension names a request may carry; their values do not reach the Agent.
const MAX_EXTENSIONS: usize = 16;
/// The longest `pinUvAuthParam` (CTAP 2.2: 16 or 32 bytes; 0 for the selection probe).
const MAX_PIN_UV_AUTH_PARAM: usize = 64;

/// The type a field must have, with the limits of its value.
#[derive(Clone, Copy)]
enum Kind {
    /// The relying party id: printable ASCII of 1 to [`MAX_RP_ID`] bytes.
    RpId,
    /// Exactly 32 bytes (`ay`).
    Hash,
    /// 1 to [`MAX_USER_ID`] bytes (`ay`).
    UserId,
    /// A name of at most [`MAX_NAME`] bytes (`s`).
    Name,
    /// At most [`MAX_LIST`] credential ids of [`CREDENTIAL_ID`] bytes (`aay`).
    CredentialList,
    /// 1 to [`MAX_ALGORITHMS`] COSE algorithm ids (`ax`).
    Algorithms,
    /// At most [`MAX_EXTENSIONS`] names of at most [`MAX_NAME`] bytes (`as`).
    Extensions,
    /// At most [`MAX_PIN_UV_AUTH_PARAM`] bytes (`ay`).
    PinUvAuthParam,
    /// An unsigned number (`u`).
    Number,
    /// A flag (`b`).
    Flag,
}

/// The fields a command may carry: name, kind and whether it must be there. A closed set: any
/// other name is refused.
fn fields_of(command: Command) -> &'static [(&'static str, Kind, bool)] {
    match command {
        Command::GetAssertion => &[
            ("rp_id", Kind::RpId, true),
            ("client_data_hash", Kind::Hash, true),
            ("allow_list", Kind::CredentialList, false),
            ("extensions", Kind::Extensions, false),
            ("up", Kind::Flag, false),
            ("uv", Kind::Flag, false),
            ("pin_uv_auth_param", Kind::PinUvAuthParam, false),
        ],
        Command::MakeCredential => &[
            ("rp_id", Kind::RpId, true),
            ("rp_name", Kind::Name, false),
            ("client_data_hash", Kind::Hash, true),
            ("user_id", Kind::UserId, true),
            ("user_name", Kind::Name, false),
            ("user_display_name", Kind::Name, false),
            ("algorithms", Kind::Algorithms, true),
            ("exclude_list", Kind::CredentialList, false),
            ("extensions", Kind::Extensions, false),
            ("rk", Kind::Flag, false),
            ("up", Kind::Flag, false),
            ("uv", Kind::Flag, false),
            ("pin_uv_auth_param", Kind::PinUvAuthParam, false),
            ("enterprise_attestation", Kind::Number, false),
        ],
    }
}

/// Whether `value` has the D-Bus type and the limits of `kind`.
fn fits(kind: Kind, value: &OwnedVariant) -> bool {
    let signature = value.value_signature().to_string();
    let Ok(value) = value.try_clone() else {
        return false;
    };
    match kind {
        Kind::RpId => {
            signature == "s"
                && String::try_from(value).is_ok_and(|id| {
                    (1..=MAX_RP_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
                })
        }
        Kind::Hash => signature == "ay" && Vec::<u8>::try_from(value).is_ok_and(|h| h.len() == 32),
        Kind::UserId => {
            signature == "ay"
                && Vec::<u8>::try_from(value).is_ok_and(|id| (1..=MAX_USER_ID).contains(&id.len()))
        }
        Kind::Name => {
            signature == "s" && String::try_from(value).is_ok_and(|name| name.len() <= MAX_NAME)
        }
        Kind::CredentialList => {
            signature == "aay"
                && Vec::<Vec<u8>>::try_from(value).is_ok_and(|ids| {
                    ids.len() <= MAX_LIST && ids.iter().all(|id| CREDENTIAL_ID.contains(&id.len()))
                })
        }
        Kind::Algorithms => {
            signature == "ax"
                && Vec::<i64>::try_from(value)
                    .is_ok_and(|ids| (1..=MAX_ALGORITHMS).contains(&ids.len()))
        }
        Kind::Extensions => {
            signature == "as"
                && Vec::<String>::try_from(value).is_ok_and(|names| {
                    names.len() <= MAX_EXTENSIONS && names.iter().all(|n| n.len() <= MAX_NAME)
                })
        }
        Kind::PinUvAuthParam => {
            signature == "ay"
                && Vec::<u8>::try_from(value).is_ok_and(|p| p.len() <= MAX_PIN_UV_AUTH_PARAM)
        }
        Kind::Number => signature == "u",
        Kind::Flag => signature == "b",
    }
}

/// Checks the fields of a request again, as the helper decoded them (ADR-0033, decision 4).
///
/// # Errors
///
/// [`ApiError::InvalidArgument`] for a name outside the command's closed set, a required field
/// that is missing, or a field of another type or beyond its limits.
pub fn check_params(command: Command, params: &Fields) -> Result<(), ApiError> {
    let allowed = fields_of(command);
    for (name, value) in params {
        let Some((_, kind, _)) = allowed.iter().find(|(known, _, _)| known == name) else {
            return Err(ApiError::InvalidArgument);
        };
        if !fits(*kind, value) {
            return Err(ApiError::InvalidArgument);
        }
    }
    if allowed
        .iter()
        .any(|(name, _, required)| *required && !params.contains_key(*name))
    {
        return Err(ApiError::InvalidArgument);
    }
    Ok(())
}

/// The token a back end watches while it waits for the user: fired when the helper cancels the
/// request or its time is up.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<(Mutex<bool>, Condvar)>);

impl Cancel {
    /// Fires the token and wakes every waiter.
    pub fn fire(&self) {
        let (fired, woken) = &*self.0;
        *fired.lock().unwrap_or_else(PoisonError::into_inner) = true;
        woken.notify_all();
    }

    /// Whether the token was fired.
    #[must_use]
    pub fn is_fired(&self) -> bool {
        *self.0 .0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until the token is fired or `limit` has passed; `true` when it was fired.
    #[must_use]
    pub fn wait(&self, limit: Duration) -> bool {
        let (fired, woken) = &*self.0;
        let guard = fired.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = woken
            .wait_timeout_while(guard, limit, |fired| !*fired)
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

/// What answers a CTAP2 request once the Agent has admitted it and checked its fields: the
/// provider, the prompt and the routing policy, later (ADR-0033, decision 5).
pub trait CtapBackend: Send + Sync {
    /// The options the key offers `uid` now, for `authenticatorGetInfo`.
    fn get_info(&self, uid: u32) -> Fields;

    /// Answers `command` for `uid`. It calls `waiting` once the request waits for the user, and
    /// ends early when `cancel` fires (its answer is then replaced by `0x2D` or `0x2F`).
    ///
    /// # Errors
    ///
    /// An [`ApiError`] when the call itself is refused; the helper answers the browser `0x7F`.
    fn answer(
        &self,
        command: Command,
        uid: u32,
        params: &Fields,
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Result<Answer, ApiError>;
}

/// The back end until the providers and the prompt are wired: the key offers neither user
/// verification nor discoverable passkeys, holds no passkey, and cannot create one.
pub struct NoProvider;

impl CtapBackend for NoProvider {
    fn get_info(&self, _uid: u32) -> Fields {
        let mut info = Fields::new();
        info.insert("uv".to_string(), OwnedVariant::from(false));
        info.insert("rk".to_string(), OwnedVariant::from(false));
        info
    }

    fn answer(
        &self,
        command: Command,
        _uid: u32,
        _params: &Fields,
        _cancel: &Cancel,
        _waiting: &dyn Fn(),
    ) -> Result<Answer, ApiError> {
        match command {
            Command::GetAssertion => Ok((ctap_status::NO_CREDENTIALS, Fields::new())),
            Command::MakeCredential => Err(ApiError::Unavailable),
        }
    }
}

/// The requests in flight: at most one per user's key (ADR-0033, decision 6), each with the
/// number the helper gave it and its cancel token.
#[derive(Clone, Default)]
pub struct Pending {
    /// The request of each uid that has one.
    requests: Arc<Mutex<HashMap<u32, (u32, Cancel)>>>,
    /// How long a request may wait; [`CTAP_LIMIT`] unless a test shortens it.
    limit: Option<Duration>,
}

/// Forgets a request when its call ends, however it ends.
struct Registered<'a> {
    /// The requests it is registered in.
    pending: &'a Pending,
    /// Its user.
    uid: u32,
    /// Its number.
    request: u32,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let mut requests = self.pending.lock();
        if requests.get(&self.uid).map(|(number, _)| *number) == Some(self.request) {
            requests.remove(&self.uid);
        }
    }
}

impl Pending {
    /// Requests that end after `limit` instead of [`CTAP_LIMIT`], for a test.
    #[must_use]
    pub fn with_limit(limit: Duration) -> Self {
        Self {
            requests: Arc::default(),
            limit: Some(limit),
        }
    }

    /// The map of requests.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, (u32, Cancel)>> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `answer` for request `request` of `uid` on a thread of its own and waits for it: its
    /// answer, `0x2D` when [`Pending::cancel`] names the request first, or `0x2F` after the limit.
    ///
    /// # Errors
    ///
    /// [`ApiError::Unavailable`] when `uid` already has a request in flight or no thread can be
    /// started; the error of `answer` otherwise.
    pub fn run(
        &self,
        uid: u32,
        request: u32,
        answer: impl FnOnce(&Cancel) -> Result<Answer, ApiError> + Send + 'static,
    ) -> Result<Answer, ApiError> {
        let cancel = Cancel::default();
        {
            let mut requests = self.lock();
            if requests.contains_key(&uid) {
                return Err(ApiError::Unavailable);
            }
            requests.insert(uid, (request, cancel.clone()));
        }
        let _registered = Registered {
            pending: self,
            uid,
            request,
        };
        let (sender, receiver) = mpsc::channel();
        let token = cancel.clone();
        std::thread::Builder::new()
            .name("linuxhello-ctap".into())
            .spawn(move || {
                let _ = sender.send(answer(&token));
            })
            .map_err(|_| ApiError::Unavailable)?;
        let until = Instant::now() + self.limit.unwrap_or(CTAP_LIMIT);
        loop {
            if cancel.is_fired() {
                return Ok((ctap_status::KEEPALIVE_CANCEL, Fields::new()));
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                cancel.fire();
                return Ok((ctap_status::USER_ACTION_TIMEOUT, Fields::new()));
            }
            match receiver.recv_timeout(left.min(CANCEL_POLL)) {
                Ok(answer) if cancel.is_fired() => {
                    drop(answer);
                    return Ok((ctap_status::KEEPALIVE_CANCEL, Fields::new()));
                }
                Ok(answer) => return answer,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(ApiError::Unavailable),
            }
        }
    }

    /// Ends whatever request the key of `uid` has in flight: its call answers `0x2D`. The virtual
    /// key manager calls it before it removes the key (ADR-0033, decision 6); a key without a
    /// request changes nothing.
    pub fn end_key(&self, uid: u32) {
        if let Some((_, cancel)) = self.lock().get(&uid) {
            cancel.fire();
        }
    }

    /// Cancels request `request` of `uid`; a request that is not in flight changes nothing.
    pub fn cancel(&self, uid: u32, request: u32) {
        if let Some((number, cancel)) = self.lock().get(&uid) {
            if *number == request {
                cancel.fire();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vkey::KeyHolders;

    /// Holds the keys of the listed uids.
    struct Holds(Vec<u32>);

    impl KeyHolders for Holds {
        fn holds(&self, uid: u32) -> bool {
            self.0.contains(&uid)
        }
    }

    fn bytes(n: usize) -> OwnedVariant {
        OwnedVariant::try_from(zbus::Variant::from(vec![7_u8; n])).unwrap()
    }

    fn text(s: &str) -> OwnedVariant {
        OwnedVariant::try_from(zbus::Variant::from(s)).unwrap()
    }

    fn ids(n: usize, len: usize) -> OwnedVariant {
        OwnedVariant::try_from(zbus::Variant::from(vec![vec![1_u8; len]; n])).unwrap()
    }

    fn assertion() -> Fields {
        let mut params = Fields::new();
        params.insert("rp_id".into(), text("github.com"));
        params.insert("client_data_hash".into(), bytes(32));
        params
    }

    fn creation() -> Fields {
        let mut params = assertion();
        params.insert("user_id".into(), bytes(16));
        params.insert(
            "algorithms".into(),
            OwnedVariant::try_from(zbus::Variant::from(vec![-7_i64])).unwrap(),
        );
        params
    }

    #[test]
    fn only_the_helpers_account_is_admitted_and_only_for_a_held_key() {
        let holds = Holds(vec![1000]);
        let holders: Option<&dyn KeyHolders> = Some(&holds);
        assert!(admit(Some(990), Some(990), 1000, holders).is_ok());
        assert_eq!(
            admit(Some(1000), Some(990), 1000, holders),
            Err(ApiError::Denied)
        );
        assert_eq!(admit(None, Some(990), 1000, holders), Err(ApiError::Denied));
        assert_eq!(admit(Some(990), None, 1000, holders), Err(ApiError::Denied));
        assert_eq!(admit(None, None, 1000, holders), Err(ApiError::Denied));
        assert_eq!(
            admit(Some(990), Some(990), 1001, holders),
            Err(ApiError::Denied)
        );
        assert_eq!(
            admit(Some(990), Some(990), 1000, None),
            Err(ApiError::Denied)
        );
    }

    #[test]
    fn well_formed_requests_pass_the_check() {
        assert_eq!(check_params(Command::GetAssertion, &assertion()), Ok(()));
        let mut full = assertion();
        full.insert("allow_list".into(), ids(MAX_LIST, 1023));
        full.insert("uv".into(), OwnedVariant::from(true));
        assert_eq!(check_params(Command::GetAssertion, &full), Ok(()));
        assert_eq!(check_params(Command::MakeCredential, &creation()), Ok(()));
    }

    #[test]
    fn a_field_outside_the_closed_set_is_refused() {
        let mut params = assertion();
        params.insert("pin_auth".into(), bytes(16));
        assert_eq!(
            check_params(Command::GetAssertion, &params),
            Err(ApiError::InvalidArgument)
        );
        // A field of the other command is outside this one's set.
        let mut params = assertion();
        params.insert("user_id".into(), bytes(16));
        assert_eq!(
            check_params(Command::GetAssertion, &params),
            Err(ApiError::InvalidArgument)
        );
    }

    #[test]
    fn a_missing_required_field_is_refused() {
        for name in ["rp_id", "client_data_hash"] {
            let mut params = assertion();
            params.remove(name);
            assert_eq!(
                check_params(Command::GetAssertion, &params),
                Err(ApiError::InvalidArgument),
                "{name}"
            );
        }
        for name in ["user_id", "algorithms"] {
            let mut params = creation();
            params.remove(name);
            assert_eq!(
                check_params(Command::MakeCredential, &params),
                Err(ApiError::InvalidArgument),
                "{name}"
            );
        }
    }

    #[test]
    fn the_rp_id_is_printable_ascii_of_1_to_253_bytes() {
        for (id, ok) in [
            ("", false),
            ("a", true),
            (&"a".repeat(253), true),
            (&"a".repeat(254), false),
            ("exa mple.com", false),
            ("exämple.com", false),
            ("example.com\n", false),
        ] {
            let mut params = assertion();
            params.insert("rp_id".into(), text(id));
            assert_eq!(
                check_params(Command::GetAssertion, &params).is_ok(),
                ok,
                "{id:?}"
            );
        }
        let mut params = assertion();
        params.insert("rp_id".into(), bytes(10));
        assert!(
            check_params(Command::GetAssertion, &params).is_err(),
            "bytes, not a string"
        );
    }

    #[test]
    fn the_client_data_hash_is_exactly_32_bytes() {
        for (n, ok) in [(0, false), (31, false), (32, true), (33, false)] {
            let mut params = assertion();
            params.insert("client_data_hash".into(), bytes(n));
            assert_eq!(
                check_params(Command::GetAssertion, &params).is_ok(),
                ok,
                "{n}"
            );
        }
        let mut params = assertion();
        params.insert("client_data_hash".into(), text(&"x".repeat(32)));
        assert!(
            check_params(Command::GetAssertion, &params).is_err(),
            "a string"
        );
    }

    #[test]
    fn a_credential_list_holds_at_most_64_ids_of_16_to_1023_bytes() {
        for (n, len, ok) in [
            (0, 16, true),
            (64, 16, true),
            (65, 16, false),
            (1, 15, false),
            (1, 1023, true),
            (1, 1024, false),
        ] {
            let mut params = assertion();
            params.insert("allow_list".into(), ids(n, len));
            assert_eq!(
                check_params(Command::GetAssertion, &params).is_ok(),
                ok,
                "{n} ids of {len}"
            );
        }
    }

    #[test]
    fn the_user_id_names_and_algorithms_have_their_limits() {
        for (n, ok) in [(0, false), (1, true), (64, true), (65, false)] {
            let mut params = creation();
            params.insert("user_id".into(), bytes(n));
            assert_eq!(
                check_params(Command::MakeCredential, &params).is_ok(),
                ok,
                "{n}"
            );
        }
        for (name, ok) in [("x".repeat(64), true), ("x".repeat(65), false)] {
            let mut params = creation();
            params.insert("user_name".into(), text(&name));
            assert_eq!(check_params(Command::MakeCredential, &params).is_ok(), ok);
        }
        for (n, ok) in [(0, false), (16, true), (17, false)] {
            let mut params = creation();
            params.insert(
                "algorithms".into(),
                OwnedVariant::try_from(zbus::Variant::from(vec![-7_i64; n])).unwrap(),
            );
            assert_eq!(
                check_params(Command::MakeCredential, &params).is_ok(),
                ok,
                "{n}"
            );
        }
        let mut params = creation();
        params.insert("rk".into(), text("yes"));
        assert!(
            check_params(Command::MakeCredential, &params).is_err(),
            "a flag is a b"
        );
    }

    fn flag(set: bool) -> OwnedVariant {
        OwnedVariant::from(set)
    }

    fn names(n: usize, len: usize) -> OwnedVariant {
        OwnedVariant::try_from(zbus::Variant::from(vec!["x".repeat(len); n])).unwrap()
    }

    /// The keys and types `linuxhello_ctap::ctap2` sends for `makeCredential`, every one present.
    fn helpers_creation() -> Fields {
        let mut params = assertion();
        params.insert("rp_name".into(), text("GitHub"));
        params.insert("user_id".into(), bytes(16));
        params.insert("user_name".into(), text("octocat"));
        params.insert("user_display_name".into(), text("The Octocat"));
        params.insert(
            "algorithms".into(),
            OwnedVariant::try_from(zbus::Variant::from(vec![-7_i64, -257])).unwrap(),
        );
        params.insert("exclude_list".into(), ids(1, 32));
        params.insert("extensions".into(), names(1, 11));
        params.insert("rk".into(), flag(true));
        params.insert("up".into(), flag(true));
        params.insert("uv".into(), flag(true));
        params.insert("pin_uv_auth_param".into(), bytes(32));
        params.insert("enterprise_attestation".into(), OwnedVariant::from(1_u32));
        params
    }

    /// The keys and types `linuxhello_ctap::ctap2` sends for `getAssertion`, every one present.
    fn helpers_assertion() -> Fields {
        let mut params = assertion();
        params.insert("allow_list".into(), ids(2, 64));
        params.insert("extensions".into(), names(0, 0));
        params.insert("up".into(), flag(true));
        params.insert("uv".into(), flag(false));
        params.insert("pin_uv_auth_param".into(), bytes(0));
        params
    }

    #[test]
    fn the_helpers_make_credential_keys_pass_the_check() {
        assert_eq!(
            check_params(Command::MakeCredential, &helpers_creation()),
            Ok(())
        );
    }

    #[test]
    fn the_helpers_get_assertion_keys_pass_the_check() {
        assert_eq!(
            check_params(Command::GetAssertion, &helpers_assertion()),
            Ok(())
        );
    }

    #[test]
    fn the_old_option_names_are_refused() {
        let mut params = assertion();
        params.insert("user_verification".into(), flag(true));
        assert_eq!(
            check_params(Command::GetAssertion, &params),
            Err(ApiError::InvalidArgument)
        );
        let mut params = creation();
        params.insert("resident_key".into(), flag(true));
        assert_eq!(
            check_params(Command::MakeCredential, &params),
            Err(ApiError::InvalidArgument)
        );
        let mut params = creation();
        params.insert(
            "algorithms".into(),
            OwnedVariant::try_from(zbus::Variant::from(vec![-7_i32])).unwrap(),
        );
        assert_eq!(
            check_params(Command::MakeCredential, &params),
            Err(ApiError::InvalidArgument),
            "algorithms are ax, not ai"
        );
    }

    #[test]
    fn extensions_and_the_pin_param_have_limits() {
        for (n, len, ok) in [(16, 64, true), (17, 1, false), (1, 65, false)] {
            let mut params = assertion();
            params.insert("extensions".into(), names(n, len));
            assert_eq!(
                check_params(Command::GetAssertion, &params).is_ok(),
                ok,
                "{n} names of {len}"
            );
        }
        for (n, ok) in [(0, true), (64, true), (65, false)] {
            let mut params = assertion();
            params.insert("pin_uv_auth_param".into(), bytes(n));
            assert_eq!(
                check_params(Command::GetAssertion, &params).is_ok(),
                ok,
                "{n}"
            );
        }
        let mut params = creation();
        params.insert("enterprise_attestation".into(), flag(true));
        assert!(
            check_params(Command::MakeCredential, &params).is_err(),
            "enterprise_attestation is a u"
        );
        let mut params = assertion();
        params.insert("enterprise_attestation".into(), OwnedVariant::from(1_u32));
        assert!(
            check_params(Command::GetAssertion, &params).is_err(),
            "not a getAssertion field"
        );
    }

    #[test]
    fn a_second_request_for_the_same_key_is_unavailable() {
        let pending = Pending::default();
        let (started, wait) = mpsc::channel();
        let first = pending.clone();
        let running = std::thread::spawn(move || {
            first.run(1000, 1, move |cancel| {
                started.send(()).unwrap();
                let _ = cancel.wait(Duration::from_secs(5));
                Ok((ctap_status::OK, Fields::new()))
            })
        });
        wait.recv().unwrap();
        assert_eq!(
            pending.run(1000, 2, |_| Ok((ctap_status::OK, Fields::new()))),
            Err(ApiError::Unavailable)
        );
        // Another user's key is not held up.
        assert_eq!(
            pending
                .run(1001, 3, |_| Ok((ctap_status::OK, Fields::new())))
                .map(|(status, _)| status),
            Ok(ctap_status::OK)
        );
        pending.cancel(1000, 1);
        assert_eq!(
            running.join().unwrap().map(|(status, _)| status),
            Ok(ctap_status::KEEPALIVE_CANCEL)
        );
        // Once it ended, the key takes a new request.
        assert!(pending
            .run(1000, 4, |_| Ok((ctap_status::OK, Fields::new())))
            .is_ok());
    }

    #[test]
    fn a_cancel_names_its_request() {
        let pending = Pending::with_limit(Duration::from_millis(300));
        let (started, wait) = mpsc::channel();
        let first = pending.clone();
        let running = std::thread::spawn(move || {
            first.run(1000, 1, move |cancel| {
                started.send(()).unwrap();
                let _ = cancel.wait(Duration::from_secs(5));
                Ok((ctap_status::OK, Fields::new()))
            })
        });
        wait.recv().unwrap();
        pending.cancel(1000, 2);
        pending.cancel(1001, 1);
        assert_eq!(
            running.join().unwrap().map(|(status, _)| status),
            Ok(ctap_status::USER_ACTION_TIMEOUT),
            "another number or another key does not cancel it"
        );
    }

    #[test]
    fn a_request_that_outlives_the_limit_ends_with_0x2f_and_fires_its_token() {
        let pending = Pending::with_limit(Duration::from_millis(100));
        let (fired, saw) = mpsc::channel();
        let answer = pending.run(1000, 1, move |cancel| {
            let _ = fired.send(cancel.wait(Duration::from_secs(5)));
            Ok((ctap_status::OK, Fields::new()))
        });
        assert_eq!(
            answer.map(|(status, _)| status),
            Ok(ctap_status::USER_ACTION_TIMEOUT)
        );
        assert_eq!(saw.recv_timeout(Duration::from_secs(2)), Ok(true));
    }

    #[test]
    fn the_back_end_without_a_provider_offers_nothing_and_finds_nothing() {
        let info = NoProvider.get_info(1000);
        assert_eq!(bool::try_from(&info["uv"]), Ok(false));
        assert_eq!(bool::try_from(&info["rk"]), Ok(false));
        let cancel = Cancel::default();
        assert_eq!(
            NoProvider
                .answer(Command::GetAssertion, 1000, &assertion(), &cancel, &|| {})
                .map(|(status, _)| status),
            Ok(ctap_status::NO_CREDENTIALS)
        );
        assert_eq!(
            NoProvider
                .answer(Command::MakeCredential, 1000, &creation(), &cancel, &|| {})
                .map(|(status, _)| status),
            Err(ApiError::Unavailable)
        );
    }

    #[test]
    fn ending_a_key_ends_its_request_with_0x2d() {
        let pending = Pending::with_limit(Duration::from_secs(5));
        // A key without a request: nothing happens.
        pending.end_key(1000);
        let mut running = Vec::new();
        for uid in [1000_u32, 1001] {
            let (started, wait) = mpsc::channel();
            let mine = pending.clone();
            running.push(std::thread::spawn(move || {
                mine.run(uid, 7, move |cancel| {
                    started.send(()).unwrap();
                    let _ = cancel.wait(Duration::from_millis(400));
                    Ok((ctap_status::OK, Fields::new()))
                })
            }));
            wait.recv().unwrap();
        }
        pending.end_key(1000);
        let mut answers = running
            .into_iter()
            .map(|thread| thread.join().unwrap().map(|(status, _)| status));
        assert_eq!(answers.next(), Some(Ok(ctap_status::KEEPALIVE_CANCEL)));
        assert_eq!(
            answers.next(),
            Some(Ok(ctap_status::OK)),
            "another user's request runs on"
        );
    }
}
