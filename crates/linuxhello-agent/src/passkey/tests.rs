use std::os::unix::fs::MetadataExt;
use std::sync::{mpsc, Arc, Mutex};

use linuxhello_tpm_provider::client::ClientError;
use linuxhello_tpm_provider::wire::{Blobs, MadeCredential};
use zbus::OwnedVariant;
use zeroize::Zeroizing;

use super::*;
use crate::audit::{AuditSink, Event};
use crate::bus::ctap::{Cancel, Command, Fields};
use crate::webauthn::{encode_credential_id, rp_id_hash, FLAG_AT, FLAG_UP, FLAG_UV};

/// A presence check that answers as told and counts its calls.
struct FakePresence {
    verify: bool,
    answer: Result<(), NoGesture>,
    asked: Mutex<u32>,
    /// Shared with the `waiting` closure of a test: the order of the calls.
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl FakePresence {
    fn new(answer: Result<(), NoGesture>) -> Self {
        Self {
            verify: true,
            answer,
            asked: Mutex::new(0),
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
        self.answer.map(|()| Gesture::Pin(Zeroizing::new([5; 32])))
    }
}

/// Keys that record their calls. `sign` signs only for the key blobs listed in `signs`.
#[derive(Default)]
struct FakeKeys {
    makes: Mutex<u32>,
    signs_tried: Mutex<Vec<Vec<u8>>>,
    signs: Vec<Vec<u8>>,
}

impl PasskeyKeys for FakeKeys {
    fn make(
        &self,
        _uid: u32,
        _gesture: &Gesture,
        _rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError> {
        *self.makes.lock().unwrap() += 1;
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

fn blobs(n: u8) -> Blobs {
    Blobs {
        public: vec![n; 20],
        private: vec![n; 30],
    }
}

/// A credential ID this back end decodes, with the passkey key's public blob `n`.
fn id(n: u8) -> Vec<u8> {
    encode_credential_id(&blobs(1), &blobs(n)).unwrap()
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
    params.insert("user_verification".into(), variant(uv));
    params
}

fn creation(uv: bool) -> Fields {
    let mut params = Fields::new();
    params.insert("rp_id".into(), variant("github.com"));
    params.insert("client_data_hash".into(), variant(vec![3_u8; 32]));
    params.insert("user_id".into(), variant(vec![9_u8; 16]));
    params.insert("algorithms".into(), variant(vec![-7_i32]));
    params.insert("user_verification".into(), variant(uv));
    params
}

struct Setup {
    backend: PasskeyBackend,
    keys: Arc<FakeKeys>,
    presence: Arc<FakePresence>,
    kept: Kept,
}

fn setup(presence: FakePresence, keys: FakeKeys, route: RpProvider) -> Setup {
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
        Arc::new(|_, _| RpProvider::Tpm),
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

#[test]
fn a_keepassxc_route_is_refused_without_a_prompt_or_a_key_call() {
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
    params.insert("algorithms".into(), variant(vec![-257_i32]));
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

#[test]
fn tpm_keys_make_a_credential_that_signs_for_its_relying_party_only() {
    use crate::methods::pin::tpm::TpmVerifier;
    use crate::pinkdf::{stretch, Params};
    use crate::pinrecord::PinRecordStore;
    use linuxhello_tpm_provider::server::Server;
    use linuxhello_tpm_provider::testing::SoftTpm;
    use std::os::unix::fs::PermissionsExt;

    let Some(soft) = SoftTpm::start() else { return };
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = dir.path().join("tpm.sock");
    let records = dir.path().join("users");
    let mut server = Server::bind(&socket, me(), me(), my_gid(), soft.open()).unwrap();
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
            let _ = server.serve_one();
        }
    });
    TpmVerifier::new(PinRecordStore::new(&records, me()), &socket)
        .with_params(Params::MINIMUM)
        .enrol(1000, b"1234")
        .unwrap();
    let store = PinRecordStore::new(&records, me());
    let record = store.load(1000).unwrap().unwrap();
    let auth: Auth = Zeroizing::new(
        *stretch(b"1234", &record.salt, &record.params, 1000)
            .unwrap()
            .as_bytes(),
    );
    let keys = TpmKeys::new(store, &socket);
    let pin = Gesture::Pin(auth);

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
    drop(stop);
}
