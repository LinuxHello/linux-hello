//! Security properties P-03 and P-11 through the whole path of a passkey (`docs/security/properties.md`).
//!
//! In plain words: a browser writes its request to the virtual security key as 64-byte reports, and
//! reads the answer the same way. Between the two, everything that decides is the real code: the
//! virtual key (`linuxhello-ctap`), the D-Bus calls, the Agent's passkey back end with its index of
//! resident passkeys, the calls of the prompt window, the PIN socket, the counter of wrong PINs, the
//! TPM provider behind its socket, and a software TPM.
//!
//! Three things stand in: a pair of sockets for the kernel's `/dev/uhid`, a thread that makes the
//! prompt window's calls for the window itself, and a flag for systemd, which starts that window.
//! Whether a program is the Agent's own window is checked by its AppArmor profile and unit, which
//! `prompt_peer.rs` and `prompt_calls.rs` test. The tests live here and not in the provider's crate,
//! because only the Agent's crate can depend on both ends.
//!
//! Needs `dbus-daemon`. Without `swtpm` the tests say so and return; with `LH_REQUIRE_SWTPM=1` its
//! absence is a failure.

mod common;

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ciborium::Value;
use common::{call, connect, my_uid, run, Daemon};
use linuxhello_agent::audit::Audit;
use linuxhello_agent::bus::{serve_with_extras, Extras, PromptWindow, WindowCheck};
use linuxhello_agent::credindex::CredentialIndex;
use linuxhello_agent::methods::pin::tpm::TpmVerifier;
use linuxhello_agent::methods::pin::{PinInbox, PinVerifier};
use linuxhello_agent::passkey::window::{Desk, PinCheck, WindowPresence, WindowUnit};
use linuxhello_agent::passkey::{PasskeyBackend, Route, TpmKeys, NOT_ALLOWED, OPERATION_DENIED};
use linuxhello_agent::pinkdf::Params;
use linuxhello_agent::pinlock::service::{Limits, PinLockService};
use linuxhello_agent::pinlock::store::PinLockFile;
use linuxhello_agent::pinrecord::PinRecordStore;
use linuxhello_agent::pinsocket::{PinSocket, REPLY_ACCEPTED};
use linuxhello_agent::policy::schema::RpProvider;
use linuxhello_agent::promptpeer::PromptPeer;
use linuxhello_agent::state::Config;
use linuxhello_agent::vkey::KeyHolders;
use linuxhello_agent::webauthn::{rp_id_hash, signed_digest, FLAG_UP, FLAG_UV};
use linuxhello_ctap::bus::{serve_keys, CTAP_BUS_NAME, CTAP_INTERFACE, CTAP_OBJECT_PATH};
use linuxhello_ctap::ctap2::{GET_ASSERTION, MAKE_CREDENTIAL};
use linuxhello_ctap::ctaphid::{frames, BROADCAST, CBOR, INIT, KEEPALIVE, REPORT_LEN};
use linuxhello_ctap::{Split, Uhid};
use linuxhello_dbus::ctap_status::NO_CREDENTIALS;
use linuxhello_tpm_provider::keys::Tpm;
use linuxhello_tpm_provider::server::Server;
use linuxhello_tpm_provider::testing::SoftTpm;
use zbus::connection::Builder;
use zbus::Connection;

/// The right PIN.
const PIN: &[u8] = b"246810";
/// The website the person has passkeys for.
const HERE: &str = "github.com";
/// Another website, which wants to use them.
const ELSEWHERE: &str = "evil.example";
/// How long anything here may take.
const LIMIT: Duration = Duration::from_secs(20);

/// The key's end of the socket pair that stands for `/dev/uhid`: one datagram is one record.
struct Device(UnixDatagram);

impl Read for Device {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buf)
    }
}

impl Write for Device {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Split for Device {
    type Reader = Device;
    type Writer = Device;
    fn split(&self) -> io::Result<(Device, Device)> {
        Ok((Device(self.0.try_clone()?), Device(self.0.try_clone()?)))
    }
}

/// The kernel: hands the browser's end of each key's socket pair to the test.
struct Kernel(Sender<UnixDatagram>);

impl Uhid for Kernel {
    type Device = Device;
    fn open(&self) -> io::Result<Device> {
        let (key, browser) = UnixDatagram::pair()?;
        self.0.send(browser).map_err(io::Error::other)?;
        Ok(Device(key))
    }
}

/// A browser with a channel to the virtual key.
struct Browser {
    device: UnixDatagram,
    channel: u32,
    /// The client data hash of the last request. It covers the website's challenge, so each request
    /// has one of its own.
    hash: Cell<[u8; 32]>,
}

impl Browser {
    /// Opens a channel, as CTAPHID asks.
    fn open(device: UnixDatagram) -> Self {
        device.set_read_timeout(Some(LIMIT)).unwrap();
        let mut browser = Self {
            device,
            channel: BROADCAST,
            hash: Cell::new([0; 32]),
        };
        let nonce = [7; 8];
        let answer = browser.exchange(INIT, &nonce);
        assert_eq!(answer[..8], nonce);
        browser.channel = u32::from_be_bytes(answer[8..12].try_into().unwrap());
        browser
    }

    /// Sends a message as the reports the kernel would pass on, and returns the key's answer.
    fn exchange(&self, command: u8, message: &[u8]) -> Vec<u8> {
        for report in frames(self.channel, command, message).unwrap() {
            // `struct uhid_event` with UHID_OUTPUT (6): type, 4096 bytes of data, size, report type.
            let mut event = vec![0_u8; 4 + 4096 + 3];
            event[..4].copy_from_slice(&6_u32.to_le_bytes());
            event[4..4 + REPORT_LEN].copy_from_slice(&report);
            event[4100..4102].copy_from_slice(&64_u16.to_le_bytes());
            self.device.send(&event).unwrap();
        }
        let first = loop {
            let report = self.report();
            if report[4] != KEEPALIVE {
                break report;
            }
        };
        assert_eq!(first[4], command, "an answer to the command: {first:?}");
        let length = usize::from(u16::from_be_bytes([first[5], first[6]]));
        let mut answer = first[7..].to_vec();
        while answer.len() < length {
            answer.extend_from_slice(&self.report()[5..]);
        }
        answer.truncate(length);
        answer
    }

    /// The next report of the key (UHID_INPUT2, 12); the record that made the key is skipped.
    fn report(&self) -> [u8; REPORT_LEN] {
        let mut event = vec![0_u8; 8192];
        loop {
            let length = self.device.recv(&mut event).expect("the key answers");
            if event[..4] == 12_u32.to_le_bytes() {
                assert!(length >= 6 + REPORT_LEN);
                return event[6..6 + REPORT_LEN].try_into().unwrap();
            }
        }
    }

    /// One CTAP2 request: the fields of the answer, or the status it was refused with.
    fn ask(&self, command: u8, fields: Vec<(i64, Value)>) -> Result<Value, u8> {
        let fields = fields.into_iter().map(|(k, v)| (Value::from(k), v));
        let mut message = vec![command];
        ciborium::into_writer(&Value::Map(fields.collect()), &mut message).unwrap();
        let answer = self.exchange(CBOR, &message);
        match answer[0] {
            0 => Ok(ciborium::from_reader(&answer[1..]).unwrap()),
            status => {
                assert_eq!(answer.len(), 1, "a refusal carries nothing but its status");
                Err(status)
            }
        }
    }

    /// The client data hash of a new request.
    fn new_hash(&self) -> [u8; 32] {
        self.hash.set([self.hash.get()[0] + 1; 32]);
        self.hash.get()
    }

    /// Makes a passkey for `website`, one that the key itself keeps if `resident`.
    fn make(&self, website: &str, resident: bool) -> Result<Passkey, u8> {
        let answer = self.ask(
            MAKE_CREDENTIAL,
            vec![
                (1, Value::Bytes(self.new_hash().to_vec())),
                (2, named(vec![("id", website.into())])),
                (3, named(vec![("id", Value::Bytes(vec![1; 16]))])),
                (4, Value::Array(vec![public_key(("alg", Value::from(-7)))])),
                (7, named(vec![("rk", resident.into()), ("uv", true.into())])),
            ],
        )?;
        // The hash of the website, flags and count (37 bytes), the AAGUID (16), the ID, the key.
        let data = bytes_of(&answer, 2);
        assert_eq!(data[..32], rp_id_hash(website));
        let end = 55 + usize::from(u16::from_be_bytes([data[53], data[54]]));
        let key: Value = ciborium::from_reader(&data[end..]).unwrap();
        let mut point = [4_u8; 65];
        point[1..33].copy_from_slice(&bytes_of(&key, -2));
        point[33..].copy_from_slice(&bytes_of(&key, -3));
        Ok(Passkey {
            id: data[55..end].to_vec(),
            point,
        })
    }

    /// Asks to sign in to `website` with one of `passkeys`, or with any the key keeps when there
    /// are none. `present` is the option `up`: without it the request is a silent probe.
    fn sign_in(&self, website: &str, passkeys: &[&Passkey], present: bool) -> Result<Signed, u8> {
        self.new_hash();
        self.send_sign_in(website, passkeys, present)
    }

    /// [`Browser::sign_in`] with the hash of the last request: the same request once more.
    fn send_sign_in(
        &self,
        website: &str,
        passkeys: &[&Passkey],
        present: bool,
    ) -> Result<Signed, u8> {
        let list = passkeys
            .iter()
            .map(|p| public_key(("id", Value::Bytes(p.id.clone()))));
        let mut fields = vec![
            (1, website.into()),
            (2, Value::Bytes(self.hash.get().to_vec())),
            (
                5,
                named(vec![("up", present.into()), ("uv", present.into())]),
            ),
        ];
        if !passkeys.is_empty() {
            fields.push((3, Value::Array(list.collect())));
        }
        let answer = self.ask(GET_ASSERTION, fields)?;
        let credential = field(&answer, &Value::from(1));
        let Value::Bytes(id) = field(credential, &"id".into()) else {
            panic!("no credential ID: {answer:?}");
        };
        Ok(Signed {
            id: id.clone(),
            data: bytes_of(&answer, 2),
            signature: bytes_of(&answer, 3),
            hash: self.hash.get(),
        })
    }
}

impl Drop for Browser {
    /// Ends the key's reader, as the kernel's UHID_STOP (3) does.
    fn drop(&mut self) {
        let _ = self.device.send(&3_u32.to_le_bytes());
    }
}

/// A passkey as the website remembers it.
struct Passkey {
    id: Vec<u8>,
    /// Its public key, an uncompressed point.
    point: [u8; 65],
}

/// The answer to a sign-in.
struct Signed {
    id: Vec<u8>,
    data: Vec<u8>,
    signature: Vec<u8>,
    /// The client data hash it was asked for.
    hash: [u8; 32],
}

/// A CBOR map with text keys.
fn named(fields: Vec<(&str, Value)>) -> Value {
    Value::Map(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

/// A map that says it is about a public key, with one more field.
fn public_key(field: (&str, Value)) -> Value {
    named(vec![field, ("type", "public-key".into())])
}

/// The value under `key` of a CBOR map.
fn field<'a>(map: &'a Value, key: &Value) -> &'a Value {
    let Value::Map(fields) = map else {
        panic!("not a map: {map:?}");
    };
    let found = fields.iter().find(|(k, _)| k == key);
    &found.unwrap_or_else(|| panic!("no {key:?} in {map:?}")).1
}

/// The byte string under the number `key` of a CBOR map.
fn bytes_of(map: &Value, key: i64) -> Vec<u8> {
    match field(map, &Value::from(key)) {
        Value::Bytes(bytes) => bytes.clone(),
        other => panic!("not bytes: {other:?}"),
    }
}

/// The two numbers of a DER signature, 32 bytes each.
fn raw_signature(der: &[u8]) -> [u8; 64] {
    let mut raw = [0; 64];
    let mut rest = &der[2..];
    for half in raw.chunks_mut(32) {
        let (number, after) = rest[2..].split_at(usize::from(rest[1]));
        let digits = &number[number.len().saturating_sub(32)..];
        half[32 - digits.len()..].copy_from_slice(digits);
        rest = after;
    }
    raw
}

/// What the person does at the next window.
#[derive(Clone, Copy, PartialEq)]
enum Person {
    /// Types this PIN.
    Types(&'static [u8]),
    /// Refuses the request.
    Refuses,
    /// Sees no window, because systemd does not start it.
    SeesNoWindow,
}

/// systemd and the window: counts the windows asked for, and wakes the thread that acts as one.
struct Windows {
    person: Arc<Mutex<Person>>,
    asked_for: Arc<Mutex<u32>>,
    opened: Mutex<Sender<()>>,
}

impl WindowUnit for Windows {
    fn start(&self, _uid: u32) -> bool {
        *self.asked_for.lock().unwrap() += 1;
        *self.person.lock().unwrap() != Person::SeesNoWindow
            && self.opened.lock().unwrap().send(()).is_ok()
    }
    fn stop(&self, _uid: u32) {}
}

/// Makes the calls of the prompt window each time one is opened, and does what the person does.
fn act_as_window(
    connection: &Connection,
    opened: &Receiver<()>,
    person: &Mutex<Person>,
    pins: &Path,
) {
    while opened.recv().is_ok() {
        let until = Instant::now() + LIMIT;
        let request = loop {
            if let Ok(reply) = run(call(connection, "GetPasskeyRequest", &())) {
                let (request, _website): (u64, String) = reply.body().deserialize().unwrap();
                break request;
            }
            assert!(Instant::now() < until, "no request waits for the window");
            std::thread::sleep(Duration::from_millis(1));
        };
        let person = *person.lock().unwrap();
        match person {
            Person::Types(pin) => {
                run(call(connection, "ExpectPasskeyPin", &(request,))).expect("announced");
                let mut stream = UnixStream::connect(pins).unwrap();
                let length = u16::try_from(pin.len()).unwrap().to_be_bytes();
                stream.write_all(&[&length[..], pin].concat()).unwrap();
                stream.shutdown(Shutdown::Write).unwrap();
                let mut reply = [9];
                stream.read_exact(&mut reply).unwrap();
                assert_eq!(reply[0], REPLY_ACCEPTED);
            }
            Person::Refuses => {
                run(call(connection, "RefusePasskeyRequest", &(request,))).expect("refused");
            }
            Person::SeesNoWindow => unreachable!("no window was opened"),
        }
    }
}

/// The Agent holds the key of this test's user.
struct Holds;

impl KeyHolders for Holds {
    fn holds(&self, uid: u32) -> bool {
        uid == my_uid()
    }
}

/// The whole path. The fields that only live as long as it does come last, the bus at the very end.
struct WholePath {
    browser: Browser,
    person: Arc<Mutex<Person>>,
    asked_for: Arc<Mutex<u32>>,
    /// Checks signatures: a second software TPM, because the provider holds the first.
    judge: Tpm,
    _judge: SoftTpm,
    _helper: Connection,
    _agent: Connection,
    _provider: Sender<()>,
    _soft: SoftTpm,
    _dir: tempfile::TempDir,
    _daemon: Daemon,
}

/// The TPM provider on a thread over `soft`; it ends when the sender is dropped.
fn provider(socket: &Path, soft: &SoftTpm) -> Sender<()> {
    let group = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().gid()
    };
    let mut server = Server::bind(socket, my_uid(), my_uid(), group, soft.open()).unwrap();
    let (stop, stopped) = channel::<()>();
    std::thread::spawn(move || {
        while stopped.try_recv() != Err(TryRecvError::Disconnected) {
            let _ = server.serve_one();
        }
    });
    stop
}

impl WholePath {
    /// Starts everything and sets the PIN. `None` without `swtpm`.
    fn start() -> Option<Self> {
        let (soft, judge) = (SoftTpm::start()?, SoftTpm::start()?);
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let at = |name: &str| -> PathBuf { dir.path().join(name) };
        let tpm_socket = at("tpm.sock");
        let provider = provider(&tpm_socket, &soft);
        let records = || PinRecordStore::new(at("users"), my_uid());
        let verifier = TpmVerifier::new(records(), &tpm_socket).with_params(Params::MINIMUM);
        verifier.enrol(my_uid(), PIN).unwrap();
        let verifier: Arc<dyn PinVerifier> = Arc::new(verifier);

        let inbox = Arc::<PinInbox>::default();
        let pin_socket = Arc::new(PinSocket::bind(&at("pin.sock"), my_uid()).unwrap());
        let deliver = Arc::clone(&inbox);
        PinSocket::serve_forever(Arc::clone(&pin_socket), move |submission| {
            deliver.deliver_to(&submission.target, submission.pin);
        });

        let daemon = Daemon::start();
        let person = Arc::new(Mutex::new(Person::Types(PIN)));
        let asked_for = Arc::<Mutex<u32>>::default();
        let (open, opened) = channel();
        let window = run(connect(&daemon));
        let own = window.unique_name().unwrap().to_string();
        let check: WindowCheck = Arc::new(move |_, caller, _| {
            let is_window = caller.as_str() == own;
            Box::pin(async move {
                if is_window {
                    PromptPeer::Pinned
                } else {
                    PromptPeer::Refused
                }
            })
        });
        let (at_window, pins) = (Arc::clone(&person), at("pin.sock"));
        std::thread::spawn(move || act_as_window(&window, &opened, &at_window, &pins));

        let desk = Arc::new(Desk::default());
        let windows = Windows {
            person: Arc::clone(&person),
            asked_for: Arc::clone(&asked_for),
            opened: Mutex::new(open),
        };
        let limits = Limits {
            max_attempts: 5,
            lockout_secs: 600,
            max_lockout_secs: 86_400,
        };
        let lock = PinLockService::start(PinLockFile::new(at("pinlock.toml"), my_uid()), limits);
        let presence =
            WindowPresence::new(Arc::clone(&desk), Arc::new(windows), Arc::new(|_| true)).with_pin(
                PinCheck {
                    inbox,
                    lock: Arc::new(lock),
                    verifier,
                    clock: || 1_000,
                },
            );
        let route = Route {
            provider: RpProvider::Tpm,
            methods: 1,
            remind_second: false,
        };
        let backend = PasskeyBackend::new(
            Arc::new(TpmKeys::new(records(), &tpm_socket)),
            Arc::new(presence),
            Arc::new(move |_, _| route),
            Arc::new(Audit::none()),
        )
        .with_index(Arc::new(CredentialIndex::new(at("users"), my_uid())));
        let extras = Extras {
            pin_socket: Some(pin_socket),
            ctap_account: Some(my_uid()),
            key_holders: Some(Arc::new(Holds)),
            ctap_backend: Some(Arc::new(backend)),
            prompt_window: Some(PromptWindow { desk, check }),
            ..Extras::default()
        };
        let (kernel, devices) = channel();
        let (agent, helper) = run(async {
            let bus = || Builder::address(daemon.address.as_str());
            let agent = serve_with_extras(bus(), Config::new(vec![]), None, extras)
                .await
                .expect("the Agent");
            let users = || format!("me:x:{}:1:Me:/:/bin/sh\n", my_uid());
            let helper = serve_keys(bus(), Kernel(kernel), users)
                .await
                .expect("the virtual key's helper");
            connect(&daemon)
                .await
                .call_method(
                    Some(CTAP_BUS_NAME),
                    CTAP_OBJECT_PATH,
                    Some(CTAP_INTERFACE),
                    "CreateKey",
                    &(my_uid(),),
                )
                .await
                .expect("CreateKey");
            (agent, helper)
        });
        Some(Self {
            browser: Browser::open(devices.recv().unwrap()),
            person,
            asked_for,
            judge: judge.open(),
            _judge: judge,
            _helper: helper,
            _agent: agent,
            _provider: provider,
            _soft: soft,
            _dir: dir,
            _daemon: daemon,
        })
    }

    /// What the person does from now on.
    fn person(&self, does: Person) {
        *self.person.lock().unwrap() = does;
    }

    /// How many windows the Agent has asked for.
    fn windows(&self) -> u32 {
        *self.asked_for.lock().unwrap()
    }

    /// Whether `answer` is a sign-in to `website` with `passkey`: it names it, says that the person
    /// was there and was verified, and carries a signature by its key.
    fn is_sign_in(&mut self, answer: &Signed, website: &str, passkey: &Passkey) -> bool {
        answer.id == passkey.id
            && answer.data[..32] == rp_id_hash(website)
            && answer.data[32] == FLAG_UP | FLAG_UV
            && self.is_signed_by(answer, passkey)
    }

    /// Whether the signature of `answer` is by the key of `passkey`.
    fn is_signed_by(&mut self, answer: &Signed, passkey: &Passkey) -> bool {
        let digest = signed_digest(&answer.data, &answer.hash);
        let signature = raw_signature(&answer.signature);
        self.judge
            .verify_credential_signature(&passkey.point, &digest, &signature)
            .expect("the TPM checks the signature")
    }
}

/// P-03: a request for one relying party is never answered with another relying party's credential.
/// The person types the right PIN at every window, so nothing but the website stands in the way.
#[test]
fn credential_for_another_relying_party_is_never_returned() {
    let Some(mut path) = WholePath::start() else {
        return;
    };
    let listed = path.browser.make(HERE, false).unwrap();
    let kept = path.browser.make(HERE, true).unwrap();
    for passkey in [&listed, &kept] {
        let answer = path.browser.sign_in(HERE, &[passkey], true).unwrap();
        assert!(path.is_sign_in(&answer, HERE, passkey));
    }

    // The other website names the passkeys, or asks for whatever there is.
    let before = path.windows();
    for passkeys in [&[&listed][..], &[&kept], &[&listed, &kept], &[]] {
        for present in [true, false] {
            let answer = path.browser.sign_in(ELSEWHERE, passkeys, present);
            assert_eq!(answer.err(), Some(NO_CREDENTIALS));
        }
    }
    assert_eq!(path.windows(), before, "the person was not even asked");

    // With a passkey of its own the other website gets that one, whatever else it names.
    let own = path.browser.make(ELSEWHERE, true).unwrap();
    for passkeys in [&[&listed, &kept, &own][..], &[]] {
        let answer = path.browser.sign_in(ELSEWHERE, passkeys, true).unwrap();
        assert!(path.is_sign_in(&answer, ELSEWHERE, &own));
        for other in [&listed, &kept] {
            assert!(!path.is_signed_by(&answer, other));
        }
    }
}

/// P-11: a signature without a user-presence confirmation is refused, and so is a new passkey.
#[test]
fn signature_without_user_presence_is_refused() {
    let Some(mut path) = WholePath::start() else {
        return;
    };
    let listed = path.browser.make(HERE, false).unwrap();
    let kept = path.browser.make(HERE, true).unwrap();
    let some_known: [&[&Passkey]; 3] = [&[&listed], &[&kept], &[]];
    for (absent, requests) in [
        (Person::Refuses, &some_known[..]),
        (Person::SeesNoWindow, &some_known[..]),
        // One wrong PIN only: after a few the provider asks the TPM nothing more, not even with
        // the right PIN, and the refusal would prove less.
        (Person::Types(b"135790"), &some_known[..1]),
    ] {
        // A sign-in first, so that the last request's confirmation would be there to misuse.
        path.person(Person::Types(PIN));
        let answer = path.browser.sign_in(HERE, &[&listed], true).unwrap();
        assert!(path.is_sign_in(&answer, HERE, &listed));

        path.person(absent);
        for passkeys in requests {
            let before = path.windows();
            let answer = path.browser.sign_in(HERE, passkeys, true);
            assert_eq!(answer.err(), Some(OPERATION_DENIED));
            assert_eq!(path.windows(), before + 1, "each request asks the person");
        }
    }
    // The same request once more, as Firefox sends it after a refusal: final, and nobody is asked
    // (P-90).
    path.person(Person::Refuses);
    let answer = path.browser.sign_in(HERE, &[&listed], true);
    assert_eq!(answer.err(), Some(OPERATION_DENIED));
    let before = path.windows();
    path.person(Person::Types(PIN));
    let answer = path.browser.send_sign_in(HERE, &[&listed], true);
    assert_eq!(answer.err(), Some(NOT_ALLOWED));
    assert_eq!(path.windows(), before);
    // No passkey is made either, and the right PIN still works after all that.
    path.person(Person::Refuses);
    let made = path.browser.make(HERE, false);
    assert_eq!(made.err(), Some(OPERATION_DENIED));
    path.person(Person::Types(PIN));
    let answer = path.browser.sign_in(HERE, &[&kept], true).unwrap();
    assert!(path.is_sign_in(&answer, HERE, &kept));

    // A silent probe asks nobody, so its answer claims nobody and its signature is worthless.
    let before = path.windows();
    let probe = path.browser.sign_in(HERE, &[&listed], false).unwrap();
    assert_eq!(path.windows(), before);
    assert_eq!(probe.data[32] & (FLAG_UP | FLAG_UV), 0);
    assert!(!path.is_signed_by(&probe, &listed));
}
