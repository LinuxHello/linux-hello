use std::os::unix::fs::MetadataExt;
use std::sync::{mpsc, Arc, Mutex};

use linuxhello_tpm_provider::client::ClientError;
use linuxhello_tpm_provider::wire::{Blobs, MadeCredential};
use zbus::OwnedVariant;
use zeroize::Zeroizing;

use super::*;
use crate::audit::{AuditSink, Event};
use crate::bus::ctap::{Cancel, Command, Fields};
use crate::pinlock::service::Limits;
use crate::pinlock::store::PinLockFile;
use crate::webauthn::{encode_credential_id, rp_id_hash, FLAG_AT, FLAG_UP, FLAG_UV};

/// When every PIN of these tests comes.
const AT: u64 = 1_000;

/// A PIN lock that one wrong PIN locks for ten minutes, and the directory of its file.
fn pin_lock() -> (Arc<PinLockService>, tempfile::TempDir) {
    let dir = crate::private_tempdir();
    let limits = Limits {
        max_attempts: 1,
        lockout_secs: 600,
        max_lockout_secs: 86_400,
    };
    let file = PinLockFile::new(dir.path().join("pinlock.toml"), me());
    (Arc::new(PinLockService::start(file, limits)), dir)
}

/// The PIN `auth` typed by user 1000, with its try counted in `lock`.
fn typed(lock: &Arc<PinLockService>, auth: Auth) -> Gesture {
    let attempt = lock.reserve_shared(1000, AT).expect("a try");
    Gesture::Pin(TypedPin::new(auth, attempt, AT))
}

/// A presence check that answers as told and counts its calls.
struct FakePresence {
    lock: Arc<PinLockService>,
    _dir: tempfile::TempDir,
    verify: bool,
    answer: Result<(), NoGesture>,
    asked: Mutex<u32>,
    /// The accounts it was asked to choose from, and the place of the one it picks.
    offered: Mutex<Vec<Account>>,
    picks: usize,
    /// The notices it was given with each question.
    noted: Mutex<Vec<Vec<&'static str>>>,
    /// Shared with the `waiting` closure of a test: the order of the calls.
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl FakePresence {
    fn new(answer: Result<(), NoGesture>) -> Self {
        let (lock, dir) = pin_lock();
        Self {
            lock,
            _dir: dir,
            verify: true,
            answer,
            asked: Mutex::new(0),
            offered: Mutex::default(),
            picks: 0,
            noted: Mutex::default(),
            log: Arc::default(),
        }
    }
}

impl Presence for FakePresence {
    fn can_verify(&self, _uid: u32) -> bool {
        self.verify
    }

    fn ask(&self, _uid: u32, _rp_id: &str, _cancel: &Cancel) -> Result<Gesture, NoGesture> {
        *self.asked.lock().unwrap() += 1;
        self.log.lock().unwrap().push("ask");
        self.answer
            .map(|()| typed(&self.lock, Zeroizing::new([5; 32])))
    }

    fn ask_noting(
        &self,
        uid: u32,
        rp_id: &str,
        notices: &[&'static str],
        cancel: &Cancel,
    ) -> Result<Gesture, NoGesture> {
        self.noted.lock().unwrap().push(notices.to_vec());
        self.ask(uid, rp_id, cancel)
    }

    fn ask_which(
        &self,
        uid: u32,
        rp_id: &str,
        accounts: &[Account],
        cancel: &Cancel,
    ) -> Result<(Gesture, usize), NoGesture> {
        *self.offered.lock().unwrap() = accounts.to_vec();
        self.ask(uid, rp_id, cancel).map(|g| (g, self.picks))
    }
}

/// Keys that record their calls. `sign` signs only for the key blobs listed in `signs`.
#[derive(Default)]
struct FakeKeys {
    makes: Mutex<u32>,
    signs_tried: Mutex<Vec<Vec<u8>>>,
    signs: Vec<Vec<u8>>,
    /// The user has no PIN record, so there is no root key.
    no_record: bool,
    /// The PIN is a wrong one.
    wrong_pin: bool,
    /// How often the PIN was checked on its own.
    checks: Mutex<u32>,
    /// That check gets no answer.
    no_check: bool,
}

/// The public part of the root key of `FakeKeys`.
const ROOT: [u8; 40] = [0x77; 40];

impl PasskeyKeys for FakeKeys {
    fn root_public(&self, _uid: u32) -> Option<Vec<u8>> {
        (!self.no_record).then(|| ROOT.to_vec())
    }

    fn pin_opens(&self, _uid: u32, _pin: &TypedPin) -> Result<bool, ClientError> {
        *self.checks.lock().unwrap() += 1;
        if self.no_check {
            return Err(ClientError::Failed);
        }
        Ok(!self.wrong_pin)
    }

    fn make(
        &self,
        _uid: u32,
        _gesture: &Gesture,
        _rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError> {
        *self.makes.lock().unwrap() += 1;
        if self.wrong_pin {
            return Ok(None);
        }
        let mut public = [1; 65];
        public[0] = 0x04;
        Ok(Some(MadeCredential {
            site_key: blobs(1),
            key: blobs(2),
            public,
        }))
    }

    fn sign(
        &self,
        _uid: u32,
        _gesture: &Gesture,
        _site_key: Blobs,
        key: Blobs,
        _rp_id_hash: [u8; 32],
        _digest: [u8; 32],
    ) -> Result<Option<[u8; 64]>, ClientError> {
        self.signs_tried.lock().unwrap().push(key.public.clone());
        if self.wrong_pin {
            return Ok(None);
        }
        if self.signs.contains(&key.public) {
            Ok(Some([0x11; 64]))
        } else {
            Err(ClientError::Failed)
        }
    }
}

/// The fields of one audit record.
type Record = Vec<(&'static str, String)>;

/// An audit sink that keeps the fields of each record.
#[derive(Clone, Default)]
struct Kept(Arc<Mutex<Vec<Record>>>);

impl AuditSink for Kept {
    fn record(&self, event: &Event) {
        self.0.lock().unwrap().push(event.fields());
    }
}

/// The route of a passkey in the TPM that needs one method.
const TPM: Route = Route {
    provider: RpProvider::Tpm,
    methods: 1,
    remind_second: false,
};

fn blobs(n: u8) -> Blobs {
    Blobs {
        public: vec![n; 20],
        private: vec![n; 30],
    }
}

/// A credential ID this back end made for `github.com`, with the passkey key's public blob `n`.
fn id(n: u8) -> Vec<u8> {
    id_of(&ROOT, "github.com", n)
}

/// A credential ID of another TPM, or from before a reset: the same key, under another root key.
fn foreign_id(n: u8) -> Vec<u8> {
    id_of(&[0x78; 40], "github.com", n)
}

/// A credential ID made under the root key `root` for `rp`.
fn id_of(root: &[u8], rp: &str, n: u8) -> Vec<u8> {
    encode_credential_id(root, &rp_id_hash(rp), &blobs(1), &blobs(n)).unwrap()
}

fn variant<T>(value: T) -> OwnedVariant
where
    zbus::Variant<'static>: From<T>,
{
    OwnedVariant::try_from(zbus::Variant::from(value)).unwrap()
}

fn assertion(allow: Vec<Vec<u8>>, uv: bool) -> Fields {
    let mut params = Fields::new();
    params.insert("rp_id".into(), variant("github.com"));
    params.insert("client_data_hash".into(), variant(vec![3_u8; 32]));
    params.insert("allow_list".into(), variant(allow));
    params.insert("uv".into(), variant(uv));
    params
}

fn creation(uv: bool) -> Fields {
    let mut params = Fields::new();
    params.insert("rp_id".into(), variant("github.com"));
    params.insert("client_data_hash".into(), variant(vec![3_u8; 32]));
    params.insert("user_id".into(), variant(vec![9_u8; 16]));
    params.insert("algorithms".into(), variant(vec![-7_i64]));
    params.insert("uv".into(), variant(uv));
    params
}

struct Setup {
    backend: PasskeyBackend,
    keys: Arc<FakeKeys>,
    presence: Arc<FakePresence>,
    kept: Kept,
}

fn setup(presence: FakePresence, keys: FakeKeys, provider: RpProvider) -> Setup {
    let methods = 1;
    let remind_second = false;
    setup_routed(
        presence,
        keys,
        Route {
            provider,
            methods,
            remind_second,
        },
    )
}

fn setup_routed(presence: FakePresence, keys: FakeKeys, route: Route) -> Setup {
    let keys = Arc::new(keys);
    let presence = Arc::new(presence);
    let kept = Kept::default();
    let backend = PasskeyBackend::new(
        Arc::clone(&keys) as Arc<dyn PasskeyKeys>,
        Arc::clone(&presence) as Arc<dyn Presence>,
        Arc::new(move |_, _| route),
        Arc::new(Audit::new(Box::new(kept.clone()))),
    );
    Setup {
        backend,
        keys,
        presence,
        kept,
    }
}

fn run(s: &Setup, command: Command, params: &Fields) -> (u8, Fields) {
    s.backend
        .answer(command, 1000, params, &Cancel::default(), &|| {})
        .unwrap()
}

fn bytes(fields: &Fields, name: &str) -> Vec<u8> {
    Vec::<u8>::try_from(fields[name].try_clone().unwrap()).unwrap()
}

#[test]
fn signature_without_a_sensor_gesture_is_refused_when_policy_requires_it() {
    let s = setup(
        FakePresence::new(Err(NoGesture::Refused)),
        FakeKeys {
            signs: vec![blobs(2).public],
            ..FakeKeys::default()
        },
        RpProvider::Tpm,
    );
    let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![id(2)], true));
    assert_eq!(status, OPERATION_DENIED);
    assert!(fields.is_empty());
    let (status, _) = run(&s, Command::MakeCredential, &creation(true));
    assert_eq!(status, OPERATION_DENIED);
    assert!(s.keys.signs_tried.lock().unwrap().is_empty());
    assert_eq!(*s.keys.makes.lock().unwrap(), 0);
}

#[test]
fn uv_flag_is_set_only_after_verification_for_this_request() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys {
            signs: vec![blobs(2).public],
            ..FakeKeys::default()
        },
        RpProvider::Tpm,
    );
    let flags = |fields: &Fields| bytes(fields, "auth_data")[32];

    let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![id(2)], true));
    assert_eq!(status, 0);
    assert_eq!(flags(&fields), FLAG_UP | FLAG_UV);
    let (_, fields) = run(&s, Command::GetAssertion, &assertion(vec![id(2)], false));
    assert_eq!(flags(&fields), FLAG_UP);

    let (status, fields) = run(&s, Command::MakeCredential, &creation(true));
    assert_eq!(status, 0);
    assert_eq!(flags(&fields), FLAG_UP | FLAG_UV | FLAG_AT);
    let (_, fields) = run(&s, Command::MakeCredential, &creation(false));
    assert_eq!(flags(&fields), FLAG_UP | FLAG_AT);
}

#[test]
fn no_prompt_advertises_no_uv_and_refuses_every_ceremony() {
    let keys = Arc::new(FakeKeys {
        signs: vec![blobs(2).public],
        ..FakeKeys::default()
    });
    let backend = PasskeyBackend::new(
        Arc::clone(&keys) as Arc<dyn PasskeyKeys>,
        Arc::new(NoPrompt),
        Arc::new(|_, _| TPM),
        Arc::new(Audit::none()),
    );
    let info = backend.get_info(1000);
    assert_eq!(bool::try_from(&info["uv"]), Ok(false));
    assert_eq!(bool::try_from(&info["rk"]), Ok(false));
    let options: HashMap<String, bool> =
        HashMap::try_from(info["options"].try_clone().unwrap()).unwrap();
    assert_eq!(options.get("uv"), Some(&false));
    assert_eq!(options.get("rk"), Some(&false));
    assert_eq!(
        Vec::<String>::try_from(info["versions"].try_clone().unwrap()).unwrap(),
        vec!["FIDO_2_0".to_string()]
    );
    assert_eq!(
        Vec::<u8>::try_from(info["aaguid"].try_clone().unwrap()).unwrap(),
        vec![0; 16]
    );
    let cancel = Cancel::default();
    for (command, params) in [
        (Command::MakeCredential, creation(true)),
        (Command::GetAssertion, assertion(vec![id(2)], true)),
    ] {
        let (status, _) = backend
            .answer(command, 1000, &params, &cancel, &|| {})
            .unwrap();
        assert_eq!(status, OPERATION_DENIED);
    }
    assert_eq!(*keys.makes.lock().unwrap(), 0);
    assert!(keys.signs_tried.lock().unwrap().is_empty());
}

/// #738: Firefox sends a refused request again at once.
#[test]
fn a_refused_request_that_is_repeated_is_not_asked_again() {
    for (command, params) in [
        (Command::MakeCredential, creation(true)),
        (Command::GetAssertion, assertion(vec![id(2)], true)),
    ] {
        let s = setup(
            FakePresence::new(Err(NoGesture::Refused)),
            keys_for(false, &[2]),
            RpProvider::Tpm,
        );
        assert_eq!(run(&s, command, &params).0, OPERATION_DENIED);
        for _ in 0..3 {
            assert_eq!(run(&s, command, &params).0, NOT_ALLOWED);
        }
        assert_eq!(*s.presence.asked.lock().unwrap(), 1);
        assert_eq!(s.kept.0.lock().unwrap().len(), 4, "each answer is audited");
        // The person tries again: the website sends a new challenge.
        let mut anew = params;
        anew.insert("client_data_hash".into(), variant(vec![4_u8; 32]));
        assert_eq!(run(&s, command, &anew).0, OPERATION_DENIED);
        assert_eq!(*s.presence.asked.lock().unwrap(), 2);
    }
}

#[test]
fn a_request_the_policy_refuses_is_final_when_it_is_repeated() {
    let route = Route {
        provider: RpProvider::Tpm,
        methods: 2,
        remind_second: false,
    };
    let s = setup_routed(FakePresence::new(Ok(())), keys_for(false, &[2]), route);
    let params = assertion(vec![id(2)], true);
    assert_eq!(run(&s, Command::GetAssertion, &params).0, OPERATION_DENIED);
    assert_eq!(run(&s, Command::GetAssertion, &params).0, NOT_ALLOWED);
}

#[test]
fn a_wrong_pin_may_be_tried_again_by_the_same_request() {
    for (command, params) in [
        (Command::MakeCredential, creation(true)),
        (Command::GetAssertion, assertion(vec![id(2)], true)),
    ] {
        let s = setup(
            FakePresence::new(Ok(())),
            keys_for(true, &[2]),
            RpProvider::Tpm,
        );
        assert_eq!(run(&s, command, &params).0, OPERATION_DENIED);
        assert!(locked_out(&s), "it was the PIN that was wrong");
        let refusals = &s.backend.refusals;
        assert!(!refusals.repeats(1000, command, &[3; 32], Instant::now()));
    }
}

#[test]
fn a_passkey_that_needs_two_methods_is_refused_without_a_prompt_or_a_key_call() {
    for provider in [RpProvider::Tpm, RpProvider::Any] {
        let keys = FakeKeys {
            signs: vec![blobs(2).public],
            ..FakeKeys::default()
        };
        let route = Route {
            provider,
            methods: 2,
            remind_second: false,
        };
        let s = setup_routed(FakePresence::new(Ok(())), keys, route);
        for (command, params) in [
            (Command::MakeCredential, creation(true)),
            (Command::GetAssertion, assertion(vec![id(2)], true)),
        ] {
            let waited = Mutex::new(false);
            let (status, fields) = s
                .backend
                .answer(command, 1000, &params, &Cancel::default(), &|| {
                    *waited.lock().unwrap() = true;
                })
                .unwrap();
            assert_eq!(status, OPERATION_DENIED);
            assert!(fields.is_empty());
            assert!(!*waited.lock().unwrap());
        }
        assert_eq!(*s.presence.asked.lock().unwrap(), 0);
        assert_eq!(*s.keys.makes.lock().unwrap(), 0);
        assert!(s.keys.signs_tried.lock().unwrap().is_empty());
        assert_eq!(s.kept.0.lock().unwrap().len(), 2, "each refusal is audited");
    }
}

#[test]
fn a_new_passkey_for_a_website_that_needs_a_second_one_shows_the_reminder() {
    // The route as the policy gives it, for a website the rule covers and for another one.
    let dir = tempfile::tempdir().unwrap();
    let admin = dir.path().join("policy.d");
    std::fs::create_dir_all(&admin).unwrap();
    let rule = "[rp_class.site]\nmatch = [\"github.com\"]\nrequire_second_credential = true\n";
    std::fs::write(admin.join("10-admin.toml"), rule).unwrap();
    let user = dir.path().join("user.toml");
    let policy = crate::policy::load::load(&admin, &user, rustix::process::getuid().as_raw());
    assert!(Route::of(&policy, "github.com").remind_second);
    assert!(!Route::of(&policy, "example.com").remind_second);

    for (remind_second, expected) in [(true, vec!["second-passkey"]), (false, vec![])] {
        let keys = FakeKeys {
            signs: vec![blobs(2).public],
            ..FakeKeys::default()
        };
        let route = Route {
            remind_second,
            ..TPM
        };
        let s = setup_routed(FakePresence::new(Ok(())), keys, route);
        let made = run(&s, Command::MakeCredential, &creation(true));
        assert_eq!(made.0, ctap_status::OK, "a reminder stops nothing");
        // A sign-in makes no passkey, so it reminds of nothing.
        run(&s, Command::GetAssertion, &assertion(vec![id(2)], true));
        assert_eq!(*s.presence.noted.lock().unwrap(), [expected, vec![]]);
    }
}

#[test]
fn the_stricter_of_session_and_website_decides_how_many_methods_a_passkey_needs() {
    let session = "[context.session]\nmethods = [\"pin\", \"fingerprint\"]\nfactors = 2\n";
    let website = "[rp_class.bank]\nmatch = [\"bank.example\"]\nfactors = 2\n";
    let dir = tempfile::tempdir().unwrap();
    let methods = |admin: &str, user: &str| {
        let (admin_dir, user_file) = (dir.path().join("policy.d"), dir.path().join("user.toml"));
        std::fs::create_dir_all(&admin_dir).unwrap();
        std::fs::write(admin_dir.join("10-admin.toml"), admin).unwrap();
        std::fs::write(&user_file, user).unwrap();
        let me = rustix::process::getuid().as_raw();
        let policy = crate::policy::load::load(&admin_dir, &user_file, me);
        ["bank.example", "github.com"].map(|rp_id| Route::of(&policy, rp_id).methods)
    };
    assert_eq!(methods("", ""), [1, 1]);
    assert_eq!(methods(website, ""), [2, 1]);
    assert_eq!(methods(session, ""), [2, 2]);
    // A user's file that does not parse leaves only the PIN, and the administrator's rules.
    assert_eq!(methods(website, "not a policy"), [2, 1]);
    assert_eq!(methods(session, "not a policy"), [2, 2]);
}

#[test]
fn a_keepassxc_route_is_never_served_from_the_tpm() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys {
            signs: vec![blobs(2).public],
            ..FakeKeys::default()
        },
        RpProvider::Keepassxc,
    );
    let (status, _) = run(&s, Command::MakeCredential, &creation(true));
    assert_eq!(status, NOT_ALLOWED);
    let (status, _) = run(&s, Command::GetAssertion, &assertion(vec![id(2)], true));
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert_eq!(*s.keys.makes.lock().unwrap(), 0);
    assert!(s.keys.signs_tried.lock().unwrap().is_empty());
    let kept = s.kept.0.lock().unwrap();
    assert_eq!(kept.len(), 2, "each refusal is audited");
    assert!(kept
        .iter()
        .all(|f| f.contains(&("LH_PROVIDER", "keepassxc".to_string()))));
}

#[test]
fn an_allow_list_with_no_decodable_id_is_0x2e_without_a_prompt() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    for allow in [vec![], vec![vec![0xFF; 40], vec![1; 16]]] {
        let (status, _) = run(&s, Command::GetAssertion, &assertion(allow, true));
        assert_eq!(status, ctap_status::NO_CREDENTIALS);
    }
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert!(s.keys.signs_tried.lock().unwrap().is_empty());
}

#[test]
fn assertion_tries_at_most_eight_ids_and_stops_at_the_first_signature() {
    // Ten decodable IDs; only the tenth signs: eight are tried, none signs.
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys {
            signs: vec![blobs(19).public],
            ..FakeKeys::default()
        },
        RpProvider::Tpm,
    );
    let allow: Vec<Vec<u8>> = (10..20).map(id).collect();
    let (status, _) = run(&s, Command::GetAssertion, &assertion(allow, true));
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    assert_eq!(s.keys.signs_tried.lock().unwrap().len(), MAX_ALLOW_TRIES);

    // The third signs: three are tried, and the answer names it.
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys {
            signs: vec![blobs(12).public, blobs(13).public],
            ..FakeKeys::default()
        },
        RpProvider::Tpm,
    );
    let allow: Vec<Vec<u8>> = (10..20).map(id).collect();
    let (status, fields) = run(&s, Command::GetAssertion, &assertion(allow, true));
    assert_eq!(status, 0);
    assert_eq!(s.keys.signs_tried.lock().unwrap().len(), 3);
    assert_eq!(bytes(&fields, "credential_id"), id(12));
    assert_eq!(
        bytes(&fields, "signature"),
        crate::webauthn::der_signature(&[0x11; 64])
    );
    assert_eq!(
        *s.presence.asked.lock().unwrap(),
        1,
        "one gesture per request"
    );
}

/// The keys `signs`, asked with a wrong PIN or the right one.
fn keys_for(wrong_pin: bool, signs: &[u8]) -> FakeKeys {
    FakeKeys {
        signs: signs.iter().map(|n| blobs(*n).public).collect(),
        wrong_pin,
        ..FakeKeys::default()
    }
}

/// Whether user 1000 is locked out; the one try there is must be settled or given back.
fn locked_out(s: &Setup) -> bool {
    match s.presence.lock.reserve(1000, AT) {
        Ok(_) => false,
        Err(crate::pinlock::PinLockError::Locked { .. }) => true,
        Err(other) => panic!("the try is neither settled nor given back: {other:?}"),
    }
}

#[test]
fn a_wrong_pin_is_counted_once_and_ends_the_request() {
    let sign_in = assertion(vec![id(2), id(3), id(4)], true);
    for (command, params) in [
        (Command::GetAssertion, &sign_in),
        (Command::MakeCredential, &creation(true)),
    ] {
        let s = setup(
            FakePresence::new(Ok(())),
            keys_for(true, &[2, 3, 4]),
            RpProvider::Tpm,
        );
        let (status, fields) = run(&s, command, params);
        assert_eq!(status, OPERATION_DENIED);
        assert!(fields.is_empty());
        assert!(locked_out(&s), "the wrong PIN counts");
        let asked = s.keys.signs_tried.lock().unwrap().len() as u32
            + *s.keys.makes.lock().unwrap()
            + *s.keys.checks.lock().unwrap();
        assert_eq!(asked, 1, "each question would count in the TPM's lockout");
    }
}

#[test]
fn a_right_pin_is_checked_by_the_key_operation_alone() {
    let known = assertion(vec![id(2)], true);
    for (command, params) in [
        (Command::GetAssertion, &known),
        (Command::MakeCredential, &creation(true)),
    ] {
        let s = setup(
            FakePresence::new(Ok(())),
            keys_for(false, &[2]),
            RpProvider::Tpm,
        );
        let (status, _) = run(&s, command, params);
        assert_eq!(status, ctap_status::OK);
        assert!(!locked_out(&s));
        assert_eq!(*s.keys.checks.lock().unwrap(), 0);
    }
}

#[test]
fn a_right_pin_clears_the_count_even_when_the_signature_fails() {
    // No passkey signs, so nothing but a check of its own tells whether the PIN was right.
    let s = setup(
        FakePresence::new(Ok(())),
        keys_for(false, &[]),
        RpProvider::Tpm,
    );
    let known = assertion(vec![id(2), id(3)], true);
    let (status, _) = run(&s, Command::GetAssertion, &known);
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    assert_eq!(*s.keys.checks.lock().unwrap(), 1);
    assert!(!locked_out(&s));
}

#[test]
fn a_wrong_pin_is_never_told_that_a_passkey_is_excluded() {
    for (wrong_pin, answer) in [(true, OPERATION_DENIED), (false, CREDENTIAL_EXCLUDED)] {
        let s = setup(
            FakePresence::new(Ok(())),
            keys_for(wrong_pin, &[]),
            RpProvider::Tpm,
        );
        let (status, _) = run(
            &s,
            Command::MakeCredential,
            &creation_excluding(vec![id(2)]),
        );
        assert_eq!(status, answer);
        assert_eq!(locked_out(&s), wrong_pin);
        assert_eq!(*s.keys.checks.lock().unwrap(), 1);
        assert_eq!(*s.keys.makes.lock().unwrap(), 0, "no key is made");
    }
}

#[test]
fn a_pin_that_could_not_be_checked_gives_its_try_back_and_answers_nothing() {
    for (command, params) in [
        (Command::GetAssertion, assertion(vec![id(2)], true)),
        (Command::MakeCredential, creation_excluding(vec![id(2)])),
    ] {
        let keys = FakeKeys {
            no_check: true,
            ..FakeKeys::default()
        };
        let s = setup(FakePresence::new(Ok(())), keys, RpProvider::Tpm);
        let (status, fields) = run(&s, command, &params);
        assert_eq!(status, OPERATION_DENIED);
        assert!(fields.is_empty());
        assert!(!locked_out(&s));
    }
}

#[test]
fn waiting_is_called_before_the_presence_check() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys {
            signs: vec![blobs(2).public],
            ..FakeKeys::default()
        },
        RpProvider::Tpm,
    );
    let log = Arc::clone(&s.presence.log);
    let waiting = || log.lock().unwrap().push("waiting");
    s.backend
        .answer(
            Command::GetAssertion,
            1000,
            &assertion(vec![id(2)], true),
            &Cancel::default(),
            &waiting,
        )
        .unwrap();
    assert_eq!(*s.presence.log.lock().unwrap(), vec!["waiting", "ask"]);
}

#[test]
fn the_audit_record_carries_the_rp_hash_prefix_and_no_rp_text() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    run(&s, Command::MakeCredential, &creation(true));
    let kept = s.kept.0.lock().unwrap();
    assert_eq!(kept.len(), 1);
    let record = &kept[0];
    let prefix: String = rp_id_hash("github.com")[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(record.contains(&("LH_RP_HASH", prefix)));
    assert!(record.contains(&("LH_UID", "1000".to_string())));
    assert!(record.contains(&("LH_PROVIDER", "tpm".to_string())));
    assert!(record.contains(&("LH_COMMAND", "make_credential".to_string())));
    assert!(record.contains(&("LH_STATUS", "0x00".to_string())));
    assert!(record.iter().all(|(_, value)| !value.contains("github")));
}

#[test]
fn a_cancelled_gesture_ends_the_request_without_a_key_call() {
    let s = setup(
        FakePresence::new(Err(NoGesture::Cancelled)),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let (status, _) = run(&s, Command::MakeCredential, &creation(true));
    assert_eq!(status, ctap_status::KEEPALIVE_CANCEL);
    assert_eq!(*s.keys.makes.lock().unwrap(), 0);
}

#[test]
fn a_creation_without_es256_is_refused_without_a_prompt() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let mut params = creation(true);
    params.insert("algorithms".into(), variant(vec![-257_i64]));
    let (status, _) = run(&s, Command::MakeCredential, &params);
    assert_eq!(status, UNSUPPORTED_ALGORITHM);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
}

// The TPM keys over the provider and a software TPM. Without `swtpm` the test returns; with
// `LH_REQUIRE_SWTPM=1` its absence is a failure (`SoftTpm::start`).

fn me() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn my_gid() -> u32 {
    std::fs::metadata("/proc/self").unwrap().gid()
}

/// A provider over a software TPM, and one user's PIN record.
struct SoftKeys {
    /// Dropped to stop the provider's thread.
    _stop: mpsc::Sender<()>,
    /// One message for each request the provider has answered.
    served: mpsc::Receiver<()>,
    /// Where the user's PINs are counted, and the directory of its file.
    lock: (Arc<PinLockService>, tempfile::TempDir),
    /// Kept here and not in the provider's thread, which may still wait for a caller when the tests
    /// end: nothing would stop the TPM then, and it would run on after the tests.
    _soft: linuxhello_tpm_provider::testing::SoftTpm,
    dir: tempfile::TempDir,
    /// The Agent's TPM key; with it an enrolment makes an unlock window too.
    agent: Option<Arc<AgentKey>>,
}

impl SoftKeys {
    /// Starts the provider and enrols user 1000 with `pin`, with an unlock window if `window` says
    /// so. `None` without `swtpm`.
    fn start(pin: &[u8], window: bool) -> Option<Self> {
        use linuxhello_tpm_provider::server::Server;
        use linuxhello_tpm_provider::testing::SoftTpm;
        use std::os::unix::fs::PermissionsExt;

        let soft = SoftTpm::start()?;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let socket = dir.path().join("tpm.sock");
        let mut server = Server::bind(&socket, me(), me(), my_gid(), soft.open()).unwrap();
        let (stop, stopped) = mpsc::channel::<()>();
        let (answered, served) = mpsc::channel();
        std::thread::spawn(move || {
            while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
                let _ = server.serve_one();
                let _ = answered.send(());
            }
        });
        let agent = window.then(|| {
            let store = crate::agentkey::AgentKeyStore::new(dir.path().join("agent.toml"), me());
            let client = TpmClient::new(&socket);
            let (key, _) = store
                .load_or_make(|auth| client.make_agent_key(auth))
                .unwrap();
            Arc::new(key)
        });
        let started = Self {
            _stop: stop,
            served,
            lock: pin_lock(),
            _soft: soft,
            dir,
            agent,
        };
        started.verifier().enrol(1000, pin).unwrap();
        Some(started)
    }

    fn store(&self) -> PinRecordStore {
        PinRecordStore::new(self.dir.path().join("users"), me())
    }

    fn verifier(&self) -> crate::methods::pin::tpm::TpmVerifier {
        let verifier = crate::methods::pin::tpm::TpmVerifier::new(
            self.store(),
            self.dir.path().join("tpm.sock"),
        )
        .with_params(crate::pinkdf::Params::MINIMUM);
        match &self.agent {
            Some(agent) => verifier.with_agent_key(Arc::clone(agent)),
            None => verifier,
        }
    }

    fn keys(&self) -> TpmKeys {
        let keys = TpmKeys::new(self.store(), self.dir.path().join("tpm.sock"));
        match &self.agent {
            Some(agent) => keys.with_agent_key(Arc::clone(agent)),
            None => keys,
        }
    }

    /// The root key's authorisation from `pin`, stretched as the record says.
    fn auth(&self, pin: &[u8]) -> Auth {
        let record = self.store().load(1000).unwrap().unwrap();
        Zeroizing::new(
            *crate::pinkdf::stretch(pin, &record.salt, &record.params, 1000)
                .unwrap()
                .as_bytes(),
        )
    }

    /// Answers a request with a back end over these keys, whose user enters `pin`.
    fn answer(&self, pin: &[u8], command: Command, params: &Fields) -> (u8, Fields) {
        PasskeyBackend::new(
            Arc::new(self.keys()),
            Arc::new(EntersPin(Arc::clone(&self.lock.0), self.auth(pin))),
            Arc::new(|_, _| TPM),
            Arc::new(Audit::none()),
        )
        .answer(command, 1000, params, &Cancel::default(), &|| {})
        .unwrap()
    }
}

/// A user who enters the PIN with this authorisation at every prompt, counted in this lock.
struct EntersPin(Arc<PinLockService>, Auth);

impl Presence for EntersPin {
    fn can_verify(&self, _uid: u32) -> bool {
        true
    }

    fn ask(&self, _uid: u32, _rp_id: &str, _cancel: &Cancel) -> Result<Gesture, NoGesture> {
        Ok(typed(&self.0, self.1.clone()))
    }
}

#[test]
fn tpm_keys_make_a_credential_that_signs_for_its_relying_party_only() {
    let Some(soft) = SoftKeys::start(b"1234", false) else {
        return;
    };
    let keys = soft.keys();
    let pin = typed(&soft.lock.0, soft.auth(b"1234"));

    let here = rp_id_hash("github.com");
    let made = keys.make(1000, &pin, here).unwrap().unwrap();
    let digest = [7; 32];
    let signed = keys.sign(
        1000,
        &pin,
        made.site_key.clone(),
        made.key.clone(),
        here,
        digest,
    );
    assert!(matches!(signed, Ok(Some(_))), "{signed:?}");
    let elsewhere = keys.sign(
        1000,
        &pin,
        made.site_key,
        made.key,
        rp_id_hash("evil.example"),
        digest,
    );
    assert!(!matches!(elsewhere, Ok(Some(_))), "{elsewhere:?}");
    // Without an unlock index a match gesture opens nothing.
    assert!(matches!(keys.make(1000, &Gesture::Match, here), Ok(None)));
}

#[test]
fn a_pin_sign_in_asks_the_provider_once() {
    let Some(soft) = SoftKeys::start(b"1234", true) else {
        return;
    };
    // How many requests the provider answered since the last count.
    let requests = || {
        let quiet = std::time::Duration::from_millis(300);
        std::iter::from_fn(|| soft.served.recv_timeout(quiet).ok()).count()
    };
    let (status, fields) = soft.answer(b"1234", Command::MakeCredential, &creation(true));
    assert_eq!(status, ctap_status::OK);
    let id = created_id(&bytes(&fields, "auth_data"));
    let sign_in = assertion(vec![id.clone()], true);
    requests();
    let (status, _) = soft.answer(b"1234", Command::GetAssertion, &sign_in);
    assert_eq!(status, ctap_status::OK);
    assert_eq!(requests(), 1, "the signature is the check");
    assert!(soft.lock.0.check(1000, AT).is_ok());

    // An excluded passkey is told only to the right PIN, which takes a check of its own.
    let excluding = creation_excluding(vec![id]);
    let (status, _) = soft.answer(b"1234", Command::MakeCredential, &excluding);
    assert_eq!(status, CREDENTIAL_EXCLUDED);
    assert_eq!(requests(), 1);
    // A wrong PIN is asked once as well, and counts in the lock.
    let (status, _) = soft.answer(b"9999", Command::GetAssertion, &sign_in);
    assert_eq!(status, OPERATION_DENIED);
    assert_eq!(requests(), 1);
    assert!(soft.lock.0.check(1000, AT).is_err());
}

#[test]
fn an_id_is_still_recognised_after_a_pin_change_and_not_after_a_reset() {
    // Enrolled with the PIN only, and with an unlock window, whose PIN change is another request to
    // the provider.
    std::thread::scope(|scope| {
        for window in [false, true] {
            scope.spawn(move || an_id_after_a_pin_change_and_a_reset(window));
        }
    });
}

/// The body of the test above, for one way of enrolling.
fn an_id_after_a_pin_change_and_a_reset(window: bool) {
    let Some(soft) = SoftKeys::start(b"1234", window) else {
        return;
    };
    let record = soft.store().load(1000).unwrap().unwrap();
    assert_eq!(record.unlock.is_some(), window);
    let (status, fields) = soft.answer(b"1234", Command::MakeCredential, &creation(true));
    assert_eq!(status, ctap_status::OK);
    let id = created_id(&bytes(&fields, "auth_data"));
    assert!(id.len() <= crate::webauthn::MAX_CREDENTIAL_ID);
    let sign_in = assertion(vec![id.clone()], true);
    let silent = probe(vec![id.clone()]);

    let known = |pin: &[u8]| {
        let (status, fields) = soft.answer(pin, Command::GetAssertion, &silent);
        assert_eq!(status, ctap_status::OK);
        assert_eq!(bytes(&fields, "credential_id"), id);
        let (status, fields) = soft.answer(pin, Command::GetAssertion, &sign_in);
        assert_eq!(status, ctap_status::OK);
        assert_eq!(bytes(&fields, "credential_id"), id);
    };
    known(b"1234");
    soft.verifier()
        .change_pin(1000, b"1234", b"86420", 0)
        .unwrap();
    known(b"86420");

    // A reset, then a new enrolment: another root key.
    soft.store().delete(1000).unwrap();
    soft.verifier().enrol(1000, b"1234").unwrap();
    for params in [&silent, &sign_in] {
        let (status, _) = soft.answer(b"1234", Command::GetAssertion, params);
        assert_eq!(status, ctap_status::NO_CREDENTIALS);
    }
}

// Resident passkeys and the Credential Index (#588).

use crate::credindex::{resident_id, CredentialIndex, Record as IndexRecord};

/// A setup whose back end keeps resident passkeys in an index under `dir`.
fn setup_with_index(
    presence: FakePresence,
    keys: FakeKeys,
    dir: &tempfile::TempDir,
) -> (Setup, Arc<CredentialIndex>) {
    let index = Arc::new(CredentialIndex::new(
        dir.path(),
        rustix::process::getuid().as_raw(),
    ));
    let mut s = setup(presence, keys, RpProvider::Tpm);
    s.backend = s.backend.with_index(Arc::clone(&index));
    (s, index)
}

fn resident_creation(uv: bool) -> Fields {
    let mut params = creation(uv);
    params.insert("rk".into(), variant(true));
    params.insert("user_name".into(), variant("octocat"));
    params.insert("user_display_name".into(), variant("The Octocat"));
    params
}

/// A record for `rp` whose passkey key has the public blob `n` (so `FakeKeys` can sign for it).
fn stored(rp: &str, user: u8, n: u8, created_at: u64) -> IndexRecord {
    IndexRecord {
        handle: [n; 16],
        rp_id: rp.into(),
        rp_id_hash: rp_id_hash(rp),
        user_id: vec![user; 8],
        user_name: Some(format!("user{user}")),
        user_display_name: Some(format!("User {user}")),
        provider: "tpm".into(),
        created_at,
        site_key: blobs(1),
        key: blobs(n),
    }
}

/// The credential ID inside the authenticator data of a creation (WebAuthn, section 6.5.1).
fn created_id(auth_data: &[u8]) -> Vec<u8> {
    let len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    auth_data[55..55 + len].to_vec()
}

#[test]
fn get_info_reports_rk_only_with_an_index() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let info = s.backend.get_info(1000);
    assert_eq!(bool::try_from(info["rk"].try_clone().unwrap()), Ok(false));
    let dir = tempfile::tempdir().unwrap();
    let (s, _) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    let info = s.backend.get_info(1000);
    assert_eq!(bool::try_from(info["rk"].try_clone().unwrap()), Ok(true));
    let options = HashMap::<String, bool>::try_from(info["options"].try_clone().unwrap()).unwrap();
    assert_eq!(options.get("rk"), Some(&true));
}

#[test]
fn a_resident_creation_writes_one_record_and_returns_its_handle() {
    let dir = tempfile::tempdir().unwrap();
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    let (status, fields) = run(&s, Command::MakeCredential, &resident_creation(true));
    assert_eq!(status, ctap_status::OK);
    let id = created_id(&bytes(&fields, "auth_data"));
    assert_eq!(id.len(), 17);
    let record = index.by_id(1000, &id).unwrap().expect("a record");
    assert_eq!(resident_id(&record.handle), id);
    assert_eq!(record.rp_id, "github.com");
    assert_eq!(record.user_id, vec![9_u8; 16]);
    assert_eq!(record.user_name.as_deref(), Some("octocat"));
    assert_eq!(record.user_display_name.as_deref(), Some("The Octocat"));
    assert_eq!(record.provider, "tpm");
    assert_eq!((record.site_key, record.key), (blobs(1), blobs(2)));
    assert_eq!(
        index.for_rp(1000, &rp_id_hash("github.com")).unwrap().len(),
        1
    );
    // A non-resident creation writes no record.
    let (status, fields) = run(&s, Command::MakeCredential, &creation(true));
    assert_eq!(status, ctap_status::OK);
    assert_ne!(created_id(&bytes(&fields, "auth_data")).len(), 17);
    assert_eq!(
        index.for_rp(1000, &rp_id_hash("github.com")).unwrap().len(),
        1
    );
}

#[test]
fn a_resident_creation_without_an_index_is_0x2b_without_a_prompt() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let (status, fields) = run(&s, Command::MakeCredential, &resident_creation(true));
    assert_eq!(status, UNSUPPORTED_OPTION);
    assert!(fields.is_empty());
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert_eq!(*s.keys.makes.lock().unwrap(), 0);
}

#[test]
fn an_assertion_without_an_allow_list_answers_from_the_index_with_one_signature() {
    let dir = tempfile::tempdir().unwrap();
    let keys = FakeKeys {
        signs: vec![blobs(5).public, blobs(6).public],
        ..FakeKeys::default()
    };
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), keys, &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    index.put(1000, stored("github.com", 2, 6, 20)).unwrap();
    index.put(1000, stored("example.com", 3, 7, 30)).unwrap();
    let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![], true));
    assert_eq!(status, ctap_status::OK);
    assert_eq!(*s.presence.asked.lock().unwrap(), 1);
    assert_eq!(s.keys.signs_tried.lock().unwrap().len(), 1, "one signature");
    assert_eq!(bytes(&fields, "credential_id"), resident_id(&[6; 16]));
    assert_eq!(bytes(&fields, "user_id"), vec![2_u8; 8]);
    assert!(!fields.contains_key("number_of_credentials"));
    // A handle in the allow list resolves through the index too.
    let (status, fields) = run(
        &s,
        Command::GetAssertion,
        &assertion(vec![resident_id(&[5; 16])], true),
    );
    assert_eq!(status, ctap_status::OK);
    assert_eq!(bytes(&fields, "credential_id"), resident_id(&[5; 16]));
    assert_eq!(bytes(&fields, "user_id"), vec![1_u8; 8]);
}

#[test]
fn the_chosen_passkey_is_the_one_that_signs() {
    let dir = tempfile::tempdir().unwrap();
    // More than an allow list may try: the oldest account can be picked too.
    let last = MAX_ALLOW_TRIES + 1;
    let signing = |numbers: std::ops::RangeInclusive<u8>| FakeKeys {
        signs: numbers.map(|n| blobs(n).public).collect(),
        ..FakeKeys::default()
    };
    let mut picky = FakePresence::new(Ok(()));
    picky.picks = last;
    let (s, index) = setup_with_index(picky, signing(10..=19), &dir);
    for n in 0..=9_u8 {
        let record = stored("github.com", n, 10 + n, u64::from(n));
        index.put(1000, record).unwrap();
    }
    index.put(1000, stored("example.com", 3, 7, 30)).unwrap();
    let (code, fields) = run(&s, Command::GetAssertion, &assertion(vec![], true));
    assert_eq!(code, ctap_status::OK);
    assert_eq!(*s.presence.asked.lock().unwrap(), 1, "one gesture");
    let offered = s.presence.offered.lock().unwrap();
    let names: Vec<&str> = offered.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names.len(), last + 1);
    assert_eq!((names[0], names[last]), ("user9", "user0"), "newest first");
    assert_eq!(bytes(&fields, "credential_id"), resident_id(&[10; 16]));
    assert_eq!(s.keys.signs_tried.lock().unwrap().len(), 1, "one signature");

    // The chosen passkey cannot sign: no other account signs in its place. A choice outside the
    // list signs nothing either.
    for (picks, expected, tried) in [
        (last, ctap_status::NO_CREDENTIALS, 1),
        (last + 1, OPERATION_DENIED, 0),
    ] {
        let mut picky = FakePresence::new(Ok(()));
        picky.picks = picks;
        let (s, _) = setup_with_index(picky, signing(11..=19), &dir);
        let (code, _) = run(&s, Command::GetAssertion, &assertion(vec![], true));
        assert_eq!(code, expected);
        assert_eq!(s.keys.signs_tried.lock().unwrap().len(), tried);
    }
}

#[test]
fn a_website_that_names_its_passkeys_or_has_one_asks_for_no_choice() {
    let dir = tempfile::tempdir().unwrap();
    let keys = FakeKeys {
        signs: vec![blobs(5).public, blobs(6).public],
        ..FakeKeys::default()
    };
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), keys, &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    let alone = assertion(vec![], true);
    assert_eq!(run(&s, Command::GetAssertion, &alone).0, ctap_status::OK);
    index.put(1000, stored("github.com", 2, 6, 20)).unwrap();
    let both = vec![resident_id(&[5; 16]), resident_id(&[6; 16])];
    let named = assertion(both, true);
    assert_eq!(run(&s, Command::GetAssertion, &named).0, ctap_status::OK);
    assert!(s.presence.offered.lock().unwrap().is_empty());
}

#[test]
fn an_empty_index_is_0x2e_without_a_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let (s, _) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    let (status, _) = run(&s, Command::GetAssertion, &assertion(vec![], true));
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
}

#[test]
fn a_handle_of_another_rp_is_dropped_before_the_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let keys = FakeKeys {
        signs: vec![blobs(7).public],
        ..FakeKeys::default()
    };
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), keys, &dir);
    index.put(1000, stored("example.com", 1, 7, 10)).unwrap();
    let (status, _) = run(
        &s,
        Command::GetAssertion,
        &assertion(vec![resident_id(&[7; 16])], true),
    );
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert!(s.keys.signs_tried.lock().unwrap().is_empty());
}

#[test]
fn user_names_are_returned_only_with_uv() {
    let dir = tempfile::tempdir().unwrap();
    let keys = FakeKeys {
        signs: vec![blobs(5).public],
        ..FakeKeys::default()
    };
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), keys, &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![], true));
    assert_eq!(status, ctap_status::OK);
    assert_eq!(
        String::try_from(fields["user_name"].try_clone().unwrap()).unwrap(),
        "user1"
    );
    assert_eq!(
        String::try_from(fields["user_display_name"].try_clone().unwrap()).unwrap(),
        "User 1"
    );
    let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![], false));
    assert_eq!(status, ctap_status::OK);
    assert_eq!(bytes(&fields, "user_id"), vec![1_u8; 8]);
    assert!(!fields.contains_key("user_name"));
    assert!(!fields.contains_key("user_display_name"));
}

#[test]
fn an_untrusted_index_fails_closed_with_0x2e() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let keys = FakeKeys {
        signs: vec![blobs(5).public],
        ..FakeKeys::default()
    };
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), keys, &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    std::fs::set_permissions(index.path(1000), std::fs::Permissions::from_mode(0o620)).unwrap();
    let (status, _) = run(&s, Command::GetAssertion, &assertion(vec![], true));
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    let (status, _) = run(
        &s,
        Command::GetAssertion,
        &assertion(vec![resident_id(&[5; 16])], true),
    );
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    // A resident creation is refused before the prompt, so no key is made for nothing.
    let (status, _) = run(&s, Command::MakeCredential, &resident_creation(true));
    assert_eq!(status, ERR_OTHER);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert_eq!(*s.keys.makes.lock().unwrap(), 0);
    assert!(s.keys.signs_tried.lock().unwrap().is_empty());
}

/// A sign-in request as Firefox's silent probe sends it: `up` is false.
fn probe(allow: Vec<Vec<u8>>) -> Fields {
    let mut params = assertion(allow, false);
    params.insert("up".into(), variant(false));
    params
}

/// The DER signature of `r = 0, s = 0`. ECDSA verification refuses it for every key and message,
/// because both numbers must be at least 1.
const NEVER_VERIFIES: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00];

#[test]
fn repeated_assertion_for_one_ceremony_prompts_once() {
    let keys = FakeKeys {
        signs: vec![blobs(2).public],
        ..FakeKeys::default()
    };
    let s = setup(FakePresence::new(Ok(())), keys, RpProvider::Tpm);
    let waited = Mutex::new(0);
    let mut real = assertion(vec![id(2)], true);
    real.insert("up".into(), variant(true));
    // Firefox: a silent probe, then the real request.
    for params in [probe(vec![id(2)]), real] {
        let (status, fields) = s
            .backend
            .answer(
                Command::GetAssertion,
                1000,
                &params,
                &Cancel::default(),
                &|| *waited.lock().unwrap() += 1,
            )
            .unwrap();
        assert_eq!(status, ctap_status::OK);
        assert_eq!(bytes(&fields, "credential_id"), id(2));
    }
    assert_eq!(*waited.lock().unwrap(), 1, "one prompt");
    assert_eq!(*s.presence.asked.lock().unwrap(), 1, "one gesture");
    assert_eq!(s.keys.signs_tried.lock().unwrap().len(), 1, "one signature");
    assert_eq!(s.kept.0.lock().unwrap().len(), 1, "one audit record");
}

#[test]
fn a_silent_probe_is_answered_without_the_key_and_never_verifies() {
    let keys = FakeKeys {
        signs: vec![blobs(2).public],
        ..FakeKeys::default()
    };
    let s = setup(FakePresence::new(Ok(())), keys, RpProvider::Tpm);
    let mut params = probe(vec![id(2)]);
    // Asking for verification does not make the probe a verification.
    params.insert("uv".into(), variant(true));
    let (status, fields) = run(&s, Command::GetAssertion, &params);
    assert_eq!(status, ctap_status::OK);
    let auth_data = bytes(&fields, "auth_data");
    assert_eq!(auth_data[..32], rp_id_hash("github.com"));
    assert_eq!(auth_data[32..], [0; 5], "no flag, no count");
    assert_eq!(bytes(&fields, "signature"), NEVER_VERIFIES);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert!(s.keys.signs_tried.lock().unwrap().is_empty());
    assert!(s.kept.0.lock().unwrap().is_empty());
}

#[test]
fn a_silent_probe_names_no_user_and_tells_nothing_without_an_allow_list() {
    let dir = tempfile::tempdir().unwrap();
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    let handle = resident_id(&[5; 16]);
    let (status, fields) = run(&s, Command::GetAssertion, &probe(vec![handle.clone()]));
    assert_eq!(status, ctap_status::OK);
    assert_eq!(bytes(&fields, "credential_id"), handle);
    assert!(fields.keys().all(|name| !name.starts_with("user_")));
    // The site has a passkey, but the answer is the one of a site without any.
    let (status, fields) = run(&s, Command::GetAssertion, &probe(vec![]));
    assert_eq!(status, ctap_status::NO_CREDENTIALS);
    assert!(fields.is_empty());
}

#[test]
fn a_silent_probe_with_no_known_credential_is_0x2e() {
    let dir = tempfile::tempdir().unwrap();
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    index.put(1000, stored("example.com", 1, 7, 10)).unwrap();
    // An ID that does not decode, and a resident passkey of another website.
    for unknown in [vec![9; 32], resident_id(&[7; 16])] {
        let (status, _) = run(&s, Command::GetAssertion, &probe(vec![unknown]));
        assert_eq!(status, ctap_status::NO_CREDENTIALS);
    }
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Keepassxc,
    );
    let (status, _) = run(&s, Command::GetAssertion, &probe(vec![id(2)]));
    assert_eq!(status, ctap_status::NO_CREDENTIALS, "routed to KeePassXC");
}

#[test]
fn selection_probes_are_refused_without_a_prompt_or_a_key_call() {
    for route in [RpProvider::Tpm, RpProvider::Keepassxc] {
        for rp_id in [".dummy", "make.me.blink"] {
            let s = setup(FakePresence::new(Ok(())), FakeKeys::default(), route);
            let mut params = creation(false);
            params.insert("rp_id".into(), variant(rp_id));
            let waited = Mutex::new(false);
            let (status, fields) = s
                .backend
                .answer(
                    Command::MakeCredential,
                    1000,
                    &params,
                    &Cancel::default(),
                    &|| *waited.lock().unwrap() = true,
                )
                .unwrap();
            assert_eq!(status, OPERATION_DENIED, "{rp_id}");
            assert!(fields.is_empty());
            assert!(!*waited.lock().unwrap());
            assert_eq!(*s.presence.asked.lock().unwrap(), 0);
            assert_eq!(*s.keys.makes.lock().unwrap(), 0);
            assert_eq!(s.kept.0.lock().unwrap().len(), 1, "a refusal is recorded");
        }
    }
}

/// A creation whose website lists `exclude` as passkeys the user already has.
fn creation_excluding(exclude: Vec<Vec<u8>>) -> Fields {
    let mut params = creation(true);
    params.insert("exclude_list".into(), variant(exclude));
    params
}

#[test]
fn an_excluded_resident_passkey_is_refused_only_after_the_gesture() {
    let dir = tempfile::tempdir().unwrap();
    let known = creation_excluding(vec![vec![9; 32], resident_id(&[5; 16])]);
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    let (status, fields) = run(&s, Command::MakeCredential, &known);
    assert_eq!(status, CREDENTIAL_EXCLUDED);
    assert!(fields.is_empty());
    assert_eq!(*s.presence.asked.lock().unwrap(), 1, "after the gesture");
    assert_eq!(*s.keys.makes.lock().unwrap(), 0, "no key is made");

    // Without a gesture a known ID and an unknown one get the same answer.
    let (s, _) = setup_with_index(
        FakePresence::new(Err(NoGesture::Refused)),
        FakeKeys::default(),
        &dir,
    );
    let unknown = creation_excluding(vec![resident_id(&[6; 16])]);
    for (n, mut params) in [known, unknown].into_iter().enumerate() {
        params.insert("client_data_hash".into(), variant(vec![n as u8; 32]));
        let (status, _) = run(&s, Command::MakeCredential, &params);
        assert_eq!(status, OPERATION_DENIED);
    }
}

#[test]
fn an_excluded_id_of_another_rp_does_not_stop_a_creation() {
    let dir = tempfile::tempdir().unwrap();
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    index.put(1000, stored("example.com", 1, 7, 10)).unwrap();
    // A resident passkey of another website, an unknown handle, and a self-contained ID this Agent
    // made for another website.
    let params = creation_excluding(vec![
        resident_id(&[7; 16]),
        resident_id(&[8; 16]),
        id_of(&ROOT, "example.com", 2),
    ]);
    let (status, _) = run(&s, Command::MakeCredential, &params);
    assert_eq!(status, ctap_status::OK);
    assert_eq!(*s.keys.makes.lock().unwrap(), 1);
}

#[test]
fn an_exclude_list_with_an_untrusted_index_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (s, index) = setup_with_index(FakePresence::new(Ok(())), FakeKeys::default(), &dir);
    index.put(1000, stored("github.com", 1, 5, 10)).unwrap();
    std::fs::set_permissions(index.path(1000), std::fs::Permissions::from_mode(0o620)).unwrap();
    let params = creation_excluding(vec![resident_id(&[5; 16])]);
    let (status, _) = run(&s, Command::MakeCredential, &params);
    assert_eq!(status, ERR_OTHER);
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    assert_eq!(*s.keys.makes.lock().unwrap(), 0);
}

#[test]
fn a_silent_probe_for_an_id_of_another_tpm_is_0x2e() {
    let keys = FakeKeys {
        signs: vec![blobs(2).public],
        ..FakeKeys::default()
    };
    let s = setup(FakePresence::new(Ok(())), keys, RpProvider::Tpm);
    // An ID of another TPM, and one this Agent made for another website.
    for unknown in [foreign_id(3), id_of(&ROOT, "example.com", 2)] {
        for params in [
            probe(vec![unknown.clone()]),
            assertion(vec![unknown.clone()], true),
        ] {
            let (status, fields) = run(&s, Command::GetAssertion, &params);
            assert_eq!(status, ctap_status::NO_CREDENTIALS);
            assert!(fields.is_empty());
        }
    }
    assert_eq!(*s.presence.asked.lock().unwrap(), 0);
    // Listed first, it no longer hides the right one: the probe names the ID of this TPM.
    let (status, fields) = run(
        &s,
        Command::GetAssertion,
        &probe(vec![foreign_id(3), id(2)]),
    );
    assert_eq!(status, ctap_status::OK);
    assert_eq!(bytes(&fields, "credential_id"), id(2));
}

#[test]
fn an_excluded_self_contained_passkey_is_refused_only_after_the_gesture() {
    // Without a Credential Index too: the ID itself is enough.
    let known = creation_excluding(vec![foreign_id(3), id(2)]);
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let (status, fields) = run(&s, Command::MakeCredential, &known);
    assert_eq!(status, CREDENTIAL_EXCLUDED);
    assert!(fields.is_empty());
    assert_eq!(*s.presence.asked.lock().unwrap(), 1, "after the gesture");
    assert_eq!(*s.keys.makes.lock().unwrap(), 0, "no key is made");

    // Without a gesture a known ID and an unknown one get the same answer.
    let s = setup(
        FakePresence::new(Err(NoGesture::Refused)),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let unknown = creation_excluding(vec![foreign_id(3)]);
    for (n, mut params) in [known, unknown].into_iter().enumerate() {
        params.insert("client_data_hash".into(), variant(vec![n as u8; 32]));
        let (status, _) = run(&s, Command::MakeCredential, &params);
        assert_eq!(status, OPERATION_DENIED);
    }
}

#[test]
fn an_id_of_another_tpm_in_the_exclude_list_does_not_stop_a_creation() {
    let s = setup(
        FakePresence::new(Ok(())),
        FakeKeys::default(),
        RpProvider::Tpm,
    );
    let params = creation_excluding(vec![foreign_id(2)]);
    let (status, _) = run(&s, Command::MakeCredential, &params);
    assert_eq!(status, ctap_status::OK);
    assert_eq!(*s.keys.makes.lock().unwrap(), 1);
}

#[test]
fn without_a_pin_record_no_self_contained_id_is_recognised_or_made() {
    let keys = FakeKeys {
        signs: vec![blobs(2).public],
        no_record: true,
        ..FakeKeys::default()
    };
    let s = setup(FakePresence::new(Ok(())), keys, RpProvider::Tpm);
    for params in [probe(vec![id(2)]), assertion(vec![id(2)], true)] {
        let (status, _) = run(&s, Command::GetAssertion, &params);
        assert_eq!(status, ctap_status::NO_CREDENTIALS);
    }
    let (status, _) = run(&s, Command::MakeCredential, &creation(true));
    assert_eq!(status, OPERATION_DENIED);
    assert_eq!(
        *s.keys.makes.lock().unwrap(),
        0,
        "no key is made for nothing"
    );
}

mod portable {
    //! Portable passkeys (ADR-0035, #580): the back end with stand-ins, then [`PasskeyFile`] on a
    //! software TPM with a stand-in for the KeePassXC bridge.

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use linuxhello_kpxc_bridge::client::ClientError as BridgeError;
    use linuxhello_kpxc_bridge::wire::{Answer, Listed, Named, Operation, Refusal, Request};
    use linuxhello_tpm_provider::wire::Password;

    use super::*;
    use crate::methods::pin::enrol::{PasskeyFiles, PinEnrolment};
    use crate::passkey::portable::{
        Bridge, Made, NewPasskey, PasskeyFile, PortableKeys, PortablePasskeys, Renewal, SignIn,
        Signed,
    };
    use crate::webauthn::{FLAG_BE, FLAG_BS};

    /// The passkey a person picks here among several: the second of the list.
    const PICKED: u8 = 2;

    /// Portable passkeys that are listed as told and sign as told, and count their uses.
    struct FakePortable {
        listed: Vec<Named>,
        answer: Result<(), NoSignature>,
        /// The IDs and flags of each signature that was asked for.
        asked: Mutex<Vec<(Vec<Vec<u8>>, u8)>>,
        /// The person has set up a passkey file.
        file: AtomicBool,
        /// The website, the account's number and its name of each passkey that was made.
        made: Mutex<Vec<(String, Vec<u8>, String)>>,
    }

    impl PortableKeys for FakePortable {
        fn listed(&self, _uid: u32, rp: &[u8; 32]) -> Vec<Named> {
            assert_eq!(rp, &rp_id_hash("github.com"));
            self.listed.clone()
        }

        fn sign(
            &self,
            _uid: u32,
            _gesture: &Gesture,
            sign_in: &SignIn<'_>,
        ) -> Result<Signed, NoSignature> {
            let asked = (sign_in.ids.to_vec(), sign_in.flags);
            self.asked.lock().unwrap().push(asked);
            self.answer.map(|()| Signed {
                credential_id: sign_in.ids[0].clone(),
                auth_data: vec![1; 37],
                signature: vec![0x30; 70],
                user_id: b"ada".to_vec(),
                user_name: "ada@home".into(),
            })
        }

        fn has_file(&self, _uid: u32) -> bool {
            self.file.load(Ordering::SeqCst)
        }

        fn make(
            &self,
            _uid: u32,
            _gesture: &Gesture,
            new: &NewPasskey<'_>,
        ) -> Result<Made, NoSignature> {
            self.made.lock().unwrap().push((
                new.rp_id.into(),
                new.user_id.to_vec(),
                new.user_name.into(),
            ));
            let mut public_key = [6; 65];
            public_key[0] = 0x04;
            self.answer.map(|()| Made {
                credential_id: vec![0x55; 32],
                public_key,
            })
        }
    }

    /// The passkey `n` of `github.com` as the list names it.
    fn named(n: u8) -> Named {
        Named {
            relying_party_hash: rp_id_hash("github.com"),
            credential_id: vec![n; 32],
            user_name: format!("ada{n}"),
            created_at: 100 - u64::from(n),
        }
    }

    /// A back end for a website routed to KeePassXC, with these passkeys in the list.
    fn routed(listed: &[u8], answer: Result<(), NoSignature>) -> (Setup, Arc<FakePortable>) {
        let portable = Arc::new(FakePortable {
            listed: listed.iter().map(|n| named(*n)).collect(),
            answer,
            asked: Mutex::default(),
            file: AtomicBool::new(true),
            made: Mutex::default(),
        });
        let presence = FakePresence {
            picks: 1,
            ..FakePresence::new(Ok(()))
        };
        let mut s = setup(presence, FakeKeys::default(), RpProvider::Keepassxc);
        let backend = std::mem::replace(
            &mut s.backend,
            PasskeyBackend::new(
                Arc::new(FakeKeys::default()),
                Arc::new(NoPrompt),
                Arc::new(|_, _| TPM),
                Arc::new(Audit::none()),
            ),
        );
        s.backend = backend.with_portable(Arc::clone(&portable) as Arc<dyn PortableKeys>);
        (s, portable)
    }

    fn prompts(s: &Setup) -> u32 {
        *s.presence.asked.lock().unwrap()
    }

    #[test]
    fn a_portable_passkey_signs_after_one_gesture_and_is_audited() {
        for allow in [vec![], vec![vec![9; 32], vec![1; 32]]] {
            let (s, portable) = routed(&[1], Ok(()));
            let (status, fields) = run(&s, Command::GetAssertion, &assertion(allow, true));
            assert_eq!(status, ctap_status::OK);
            assert_eq!(bytes(&fields, "credential_id"), [1; 32]);
            assert_eq!(bytes(&fields, "user_id"), b"ada");
            assert!(fields.contains_key("user_name"));
            assert_eq!(prompts(&s), 1);
            // Only what the list knows is looked for in the file.
            let asked = portable.asked.lock().unwrap();
            assert_eq!(*asked, [(vec![vec![1; 32]], FLAG_UP | FLAG_UV)]);
            assert!(!locked_out(&s), "a right PIN");
            let kept = s.kept.0.lock().unwrap();
            assert_eq!(kept.len(), 1);
            assert!(kept[0].contains(&("LH_PROVIDER", "keepassxc".to_string())));
            assert!(s.keys.signs_tried.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn without_verification_the_flag_and_the_name_are_left_out() {
        let (s, portable) = routed(&[1], Ok(()));
        let (_, fields) = run(&s, Command::GetAssertion, &assertion(vec![], false));
        assert_eq!(portable.asked.lock().unwrap()[0].1, FLAG_UP);
        assert!(fields.contains_key("user_id") && !fields.contains_key("user_name"));
    }

    /// P-88: see `docs/security/properties.md`.
    #[test]
    fn the_passkey_file_is_never_opened_for_a_silent_probe() {
        let (s, portable) = routed(&[1], Ok(()));
        let (status, fields) = run(&s, Command::GetAssertion, &probe(vec![vec![1; 32]]));
        assert_eq!(status, ctap_status::OK);
        assert_eq!(bytes(&fields, "signature"), NEVER_VERIFIES);
        assert_eq!(bytes(&fields, "auth_data")[32], 0);
        for unknown in [vec![], vec![vec![2; 32]]] {
            let (status, _) = run(&s, Command::GetAssertion, &probe(unknown));
            assert_eq!(status, ctap_status::NO_CREDENTIALS);
        }
        assert_eq!(prompts(&s), 0);
        assert!(portable.asked.lock().unwrap().is_empty());
    }

    /// P-86 and P-89: see `docs/security/properties.md`.
    #[test]
    fn a_portable_passkey_is_chosen_by_its_account_name() {
        let (s, portable) = routed(&[1, 2, 3], Ok(()));
        let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![], true));
        assert_eq!(status, ctap_status::OK);
        let offered: Vec<_> = {
            let offered = s.presence.offered.lock().unwrap();
            let seen = offered.iter();
            seen.map(|a| (a.name.clone(), a.display_name.clone(), a.created_at))
                .collect()
        };
        let account = |n: u8| (format!("ada{n}"), String::new(), 100 - u64::from(n));
        assert_eq!(offered, [account(1), account(2), account(3)]);
        // Only the picked one goes further.
        assert_eq!(bytes(&fields, "credential_id"), [PICKED; 32]);
        let asked = portable.asked.lock().unwrap();
        assert_eq!(*asked, [(vec![vec![PICKED; 32]], FLAG_UP | FLAG_UV)]);
        assert_eq!(prompts(&s), 1);
    }

    #[test]
    fn a_website_that_names_one_of_several_portable_passkeys_asks_for_no_choice() {
        let (s, portable) = routed(&[1, 2], Ok(()));
        let named = assertion(vec![vec![2; 32]], true);
        let (status, fields) = run(&s, Command::GetAssertion, &named);
        assert_eq!(status, ctap_status::OK);
        assert_eq!(bytes(&fields, "credential_id"), [2; 32]);
        assert!(s.presence.offered.lock().unwrap().is_empty());
        assert_eq!(portable.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn nothing_listed_or_two_methods_asked_for_gives_no_prompt() {
        let (s, _) = routed(&[], Ok(()));
        let (status, _) = run(&s, Command::GetAssertion, &assertion(vec![], true));
        assert_eq!((status, prompts(&s)), (ctap_status::NO_CREDENTIALS, 0));

        let mut s = setup_routed(
            FakePresence::new(Ok(())),
            FakeKeys::default(),
            Route {
                provider: RpProvider::Keepassxc,
                methods: 2,
                remind_second: false,
            },
        );
        let (one, _) = routed(&[1], Ok(()));
        s.backend.portable = one.backend.portable;
        let (status, _) = run(&s, Command::GetAssertion, &assertion(vec![], true));
        assert_eq!((status, prompts(&s)), (OPERATION_DENIED, 0));
    }

    #[test]
    fn a_refused_portable_request_that_is_repeated_is_not_asked_again() {
        for (command, params) in [
            (Command::GetAssertion, assertion(vec![], true)),
            (Command::MakeCredential, creation(true)),
        ] {
            let (mut s, _) = routed(&[1], Ok(()));
            s.backend.presence = Arc::new(FakePresence::new(Err(NoGesture::Refused)));
            assert_eq!(run(&s, command, &params).0, OPERATION_DENIED);
            assert_eq!(run(&s, command, &params).0, NOT_ALLOWED);
        }
    }

    #[test]
    fn every_failure_to_sign_is_a_refusal_and_only_a_wrong_pin_counts() {
        for (why, expected, counts) in [
            (NoSignature::NotOpened, OPERATION_DENIED, true),
            (NoSignature::Gone, ctap_status::NO_CREDENTIALS, false),
            (
                NoSignature::Failed { opened: true },
                OPERATION_DENIED,
                false,
            ),
            (
                NoSignature::Failed { opened: false },
                OPERATION_DENIED,
                false,
            ),
        ] {
            let (s, _) = routed(&[1], Err(why));
            let (status, fields) = run(&s, Command::GetAssertion, &assertion(vec![], true));
            assert_eq!(status, expected, "{why:?}");
            assert!(fields.is_empty());
            assert_eq!(locked_out(&s), counts, "{why:?}");
            // Only when nothing else told is the PIN checked on its own.
            let alone = u32::from(why == NoSignature::Failed { opened: false });
            assert_eq!(*s.keys.checks.lock().unwrap(), alone, "{why:?}");
        }
    }

    #[test]
    fn a_portable_passkey_is_made_after_one_gesture_and_is_audited() {
        let (s, portable) = routed(&[1], Ok(()));
        let mut params = creation(true);
        params.insert("user_name".into(), variant("ada@home"));
        let (status, fields) = run(&s, Command::MakeCredential, &params);
        assert_eq!(status, ctap_status::OK);
        let auth_data = bytes(&fields, "auth_data");
        assert_eq!(auth_data[..32], rp_id_hash("github.com"));
        let flags = FLAG_UP | FLAG_UV | FLAG_AT | FLAG_BE | FLAG_BS;
        assert_eq!(auth_data[32], flags);
        assert_eq!(created_id(&auth_data), [0x55; 32]);
        let made = portable.made.lock().unwrap();
        let expected = (
            "github.com".to_string(),
            vec![9; 16],
            "ada@home".to_string(),
        );
        assert_eq!(*made, [expected]);
        assert_eq!(prompts(&s), 1);
        assert_eq!(*s.keys.makes.lock().unwrap(), 0, "nothing in the TPM");
        let kept = s.kept.0.lock().unwrap();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].contains(&("LH_PROVIDER", "keepassxc".to_string())));
    }

    #[test]
    fn without_a_passkey_file_a_creation_is_refused_before_the_prompt() {
        let (s, portable) = routed(&[], Ok(()));
        portable.file.store(false, Ordering::SeqCst);
        let (status, _) = run(&s, Command::MakeCredential, &creation(true));
        assert_eq!((status, prompts(&s)), (NOT_ALLOWED, 0));
        assert!(portable.made.lock().unwrap().is_empty());
        assert_eq!(*s.keys.makes.lock().unwrap(), 0, "nor in the TPM");
        // Nor is a key asked for that the bridge cannot make.
        portable.file.store(true, Ordering::SeqCst);
        let mut other = creation(true);
        other.insert("algorithms".into(), variant(vec![-257_i64]));
        let (status, _) = run(&s, Command::MakeCredential, &other);
        assert_eq!((status, prompts(&s)), (UNSUPPORTED_ALGORITHM, 0));
    }

    #[test]
    fn an_excluded_portable_passkey_is_refused_only_after_the_gesture() {
        let (s, portable) = routed(&[1, 2], Ok(()));
        let excluding = creation_excluding(vec![vec![9; 32], vec![2; 32]]);
        let (status, _) = run(&s, Command::MakeCredential, &excluding);
        assert_eq!((status, prompts(&s)), (CREDENTIAL_EXCLUDED, 1));
        assert!(portable.made.lock().unwrap().is_empty());
        assert_eq!(*s.keys.checks.lock().unwrap(), 1, "the PIN was judged");
        let (status, _) = run(
            &s,
            Command::MakeCredential,
            &creation_excluding(vec![vec![9; 32]]),
        );
        assert_eq!(status, ctap_status::OK);
    }

    #[test]
    fn the_reminder_of_a_second_passkey_is_shown_for_a_portable_one_too() {
        let (one, _) = routed(&[], Ok(()));
        let route = Route {
            provider: RpProvider::Keepassxc,
            methods: 1,
            remind_second: true,
        };
        let mut s = setup_routed(FakePresence::new(Ok(())), FakeKeys::default(), route);
        s.backend.portable = one.backend.portable;
        let (status, _) = run(&s, Command::MakeCredential, &creation(true));
        assert_eq!(status, ctap_status::OK);
        let noted = s.presence.noted.lock().unwrap();
        assert_eq!(*noted, [vec![passkey_notice::SECOND_PASSKEY]]);
    }

    #[test]
    fn a_creation_that_fails_is_a_refusal_and_only_a_wrong_pin_counts() {
        for (why, expected, counts) in [
            (NoSignature::NotOpened, OPERATION_DENIED, true),
            (NoSignature::Gone, NOT_ALLOWED, false),
            (
                NoSignature::Failed { opened: true },
                OPERATION_DENIED,
                false,
            ),
        ] {
            let (s, _) = routed(&[], Err(why));
            let (status, fields) = run(&s, Command::MakeCredential, &creation(true));
            assert_eq!(status, expected, "{why:?}");
            assert!(fields.is_empty());
            assert_eq!(locked_out(&s), counts, "{why:?}");
        }
    }

    /// The password of the passkey file.
    const PASSWORD: &str = "correct horse";

    /// A stand-in for the bridge, with one passkey for `github.com` in the file.
    struct FakeBridge {
        /// The passkey is still in the file.
        there: AtomicBool,
        /// A second passkey was made.
        made: AtomicBool,
        /// The name of each operation that was asked for.
        asked: Mutex<Vec<&'static str>>,
    }

    impl Bridge for FakeBridge {
        fn ask(&self, uid: u32, request: &Request) -> Result<Answer, BridgeError> {
            assert_eq!(uid, 1000);
            assert!(request.password.as_str() == PASSWORD);
            self.asked.lock().unwrap().push(request.operation.name());
            let there = self.there.load(Ordering::SeqCst);
            match &request.operation {
                Operation::List { relying_party } if relying_party == "github.com" && there => {
                    Ok(Answer::Listed(vec![Listed {
                        credential_id: vec![1; 32],
                        user_handle: b"ada".to_vec(),
                        user_name: "ada@home".into(),
                        backup_eligible: true,
                        backup_state: true,
                    }]))
                }
                Operation::List { .. } => Ok(Answer::Listed(vec![])),
                // "Signs" by saying what it was asked to sign, so that a test can compare.
                Operation::Sign {
                    authenticator_data,
                    client_data_hash,
                    ..
                } => Ok(Answer::Signed(
                    [&authenticator_data[..], client_data_hash].concat(),
                )),
                Operation::Create { user_name, .. } if there => {
                    assert_eq!(user_name, "ada@home");
                    self.made.store(true, Ordering::SeqCst);
                    Ok(Answer::Created {
                        credential_id: vec![2; 32],
                        public_key: [4; 65],
                    })
                }
                _ => Err(BridgeError::Refused(Refusal::NoFile)),
            }
        }
    }

    impl PasskeyFiles for FakeBridge {
        fn set_up(&self, _uid: u32, _password: Zeroizing<String>) -> bool {
            true
        }

        fn list(&self, _uid: u32, _password: Zeroizing<String>) -> Option<Vec<Named>> {
            self.asked.lock().unwrap().push("list-all");
            let mut all = Vec::new();
            if self.there.load(Ordering::SeqCst) {
                all.push(named(1));
            }
            if self.made.load(Ordering::SeqCst) {
                all.push(named(2));
            }
            Some(all)
        }
    }

    impl FakeBridge {
        /// What was asked since the last call, once the renewal that ends it was asked for.
        fn asked_until_the_renewal(&self) -> Vec<&'static str> {
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                {
                    let mut asked = self.asked.lock().unwrap();
                    if asked.last() == Some(&"list-all") {
                        return std::mem::take(&mut *asked);
                    }
                }
                assert!(Instant::now() < until, "the list was not renewed");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// The real [`PasskeyFile`] on a software TPM whose user has set up a file.
    fn real(soft: &SoftKeys) -> (PasskeyFile, Arc<FakeBridge>) {
        let bridge = Arc::new(FakeBridge {
            there: AtomicBool::new(true),
            made: AtomicBool::new(false),
            asked: Mutex::default(),
        });
        let root = soft.dir.path().join("users");
        let renewal = Arc::new(Renewal::new(
            Arc::new(PortablePasskeys::new(root, me())),
            soft.store(),
            soft.dir.path().join("tpm.sock"),
            Arc::clone(&bridge) as Arc<dyn PasskeyFiles>,
        ));
        let password = Password::new(Zeroizing::new(PASSWORD.as_bytes().to_vec())).unwrap();
        soft.verifier()
            .with_portable_passkeys(Arc::clone(&renewal))
            .seal_file_password(1000, b"1234", password)
            .unwrap();
        assert_eq!(bridge.asked_until_the_renewal(), ["list-all"]);
        let keys = Arc::new(soft.keys());
        let file = PasskeyFile::new(keys, renewal, Arc::clone(&bridge) as Arc<dyn Bridge>);
        // The renewal has been asked for; its list is there a moment later.
        let until = Instant::now() + Duration::from_secs(10);
        while file.listed(1000, &rp_id_hash("github.com")).is_empty() {
            assert!(Instant::now() < until, "no list");
            std::thread::sleep(Duration::from_millis(10));
        }
        (file, bridge)
    }

    const HASH: [u8; 32] = [3; 32];

    fn sign_in(ids: &[Vec<u8>]) -> SignIn<'_> {
        SignIn {
            rp_id: "github.com",
            ids,
            flags: FLAG_UP | FLAG_UV,
            client_data_hash: &HASH,
        }
    }

    #[test]
    fn the_flags_of_a_portable_passkey_say_that_it_can_be_copied() {
        let Some(soft) = SoftKeys::start(b"1234", false) else {
            return;
        };
        let (file, bridge) = real(&soft);
        let pin = typed(&soft.lock.0, soft.auth(b"1234"));
        let ids = [vec![1; 32]];
        let signed = file.sign(1000, &pin, &sign_in(&ids)).unwrap();
        assert_eq!(signed.auth_data[..32], rp_id_hash("github.com"));
        let flags = FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS;
        assert_eq!(signed.auth_data[32], flags);
        // What was signed is what the website gets.
        assert_eq!(signed.signature, [&signed.auth_data[..], &HASH].concat());
        assert_eq!(
            bridge.asked_until_the_renewal(),
            ["list", "sign", "list-all"]
        );
    }

    #[test]
    fn a_wrong_pin_opens_no_file() {
        let Some(soft) = SoftKeys::start(b"1234", false) else {
            return;
        };
        let (file, bridge) = real(&soft);
        let wrong = typed(&soft.lock.0, soft.auth(b"9999"));
        let ids = [vec![1; 32]];
        let refused = file.sign(1000, &wrong, &sign_in(&ids));
        assert_eq!(refused, Err(NoSignature::NotOpened));
        assert!(bridge.asked.lock().unwrap().is_empty());
        // Nor does a fingerprint without an unlock window.
        let refused = file.sign(1000, &Gesture::Match, &sign_in(&ids));
        assert_eq!(refused, Err(NoSignature::NotOpened));
        assert!(bridge.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn a_fingerprint_opens_the_file_only_in_the_unlock_window() {
        use crate::unlock::Closer;
        let Some(soft) = SoftKeys::start(b"1234", true) else {
            return;
        };
        let (file, bridge) = real(&soft);
        let ids = [vec![1; 32]];
        soft.verifier().close(1000).unwrap();
        let closed = file.sign(1000, &Gesture::Match, &sign_in(&ids));
        assert_eq!(closed, Err(NoSignature::NotOpened));
        assert!(bridge.asked.lock().unwrap().is_empty());
        use crate::methods::pin::PinVerifier;
        assert_eq!(
            soft.verifier().verify_and_open(1000, b"1234", true),
            Ok(true)
        );
        assert!(file.sign(1000, &Gesture::Match, &sign_in(&ids)).is_ok());
    }

    #[test]
    fn a_portable_passkey_that_is_gone_gives_no_credentials_and_leaves_the_list() {
        let Some(soft) = SoftKeys::start(b"1234", false) else {
            return;
        };
        let (file, bridge) = real(&soft);
        bridge.there.store(false, Ordering::SeqCst);
        let pin = typed(&soft.lock.0, soft.auth(b"1234"));
        let ids = [vec![1; 32]];
        let gone = file.sign(1000, &pin, &sign_in(&ids));
        assert_eq!(gone, Err(NoSignature::Gone));
        assert_eq!(bridge.asked_until_the_renewal(), ["list", "list-all"]);
        let until = Instant::now() + Duration::from_secs(10);
        while !file.listed(1000, &rp_id_hash("github.com")).is_empty() {
            assert!(Instant::now() < until, "still listed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_portable_passkey_that_was_made_joins_the_list() {
        let Some(soft) = SoftKeys::start(b"1234", false) else {
            return;
        };
        let (file, bridge) = real(&soft);
        assert!(file.has_file(1000) && !file.has_file(1001));
        let new = NewPasskey {
            rp_id: "github.com",
            user_id: b"ada",
            user_name: "ada@home",
        };
        let wrong = typed(&soft.lock.0, soft.auth(b"9999"));
        assert_eq!(file.make(1000, &wrong, &new), Err(NoSignature::NotOpened));
        assert!(bridge.asked.lock().unwrap().is_empty());
        drop(wrong);
        let pin = typed(&soft.lock.0, soft.auth(b"1234"));
        let made = file.make(1000, &pin, &new).unwrap();
        assert_eq!(made.credential_id, [2; 32]);
        assert_eq!(bridge.asked_until_the_renewal(), ["create", "list-all"]);
        let until = Instant::now() + Duration::from_secs(10);
        while file.listed(1000, &rp_id_hash("github.com")).len() < 2 {
            assert!(Instant::now() < until, "not listed");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
