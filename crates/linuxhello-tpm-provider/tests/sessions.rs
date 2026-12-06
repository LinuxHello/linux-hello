//! The authorisation value never crosses the TPM interface in clear (ADR-0021, decision 3).
//!
//! A recording proxy sits between the key service and a software TPM and keeps every byte the
//! service sends. A control first shows that the method sees what it should: a plain password
//! session puts the value into the stream. Then enrolling, checking and changing a PIN through the
//! key service must leave neither the old nor the new value in it.
//!
//! A second proxy reads which key each session's salt is encrypted to: a check and a change must
//! use the root key named by the record, not the primary the TPM's answer named (R-25, #367).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use linuxhello_tpm_provider::keys::{Tpm, AUTH_BYTES};
use linuxhello_tpm_provider::testing::SoftTpm;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{Auth, RsaExponent, SymmetricDefinitionObject};
use tss_esapi::utils::create_restricted_decryption_rsa_public;
use tss_esapi::{Context, TctiNameConf};

/// A proxy to the software TPM that records what the client sends on the data channel.
struct Recorder {
    /// The `swtpm:` TCTI string that points at the proxy.
    tcti: String,
    /// Every byte the client sent so far.
    sent: Arc<Mutex<Vec<u8>>>,
}

/// Copies `from` to `to` until either ends, handing every chunk to `record`.
fn pump(mut from: TcpStream, mut to: TcpStream, record: impl Fn(&[u8]) + Send + 'static) {
    thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        while let Ok(n) = from.read(&mut buffer) {
            // Recorded before it is forwarded, so that the TPM's answer cannot be read by the test
            // before the request is in the log.
            record(&buffer[..n]);
            if n == 0 || to.write_all(&buffer[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(std::net::Shutdown::Both);
    });
}

/// Accepts connections on `listener` and forwards each to `target`.
fn forward(listener: TcpListener, target: u16, record: impl Fn(&[u8]) + Send + Clone + 'static) {
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let Ok(server) = TcpStream::connect(("127.0.0.1", target)) else {
                continue;
            };
            pump(
                client.try_clone().unwrap(),
                server.try_clone().unwrap(),
                record.clone(),
            );
            pump(server, client, |_| {});
        }
    });
}

impl Recorder {
    /// A proxy in front of `soft` on two adjacent free ports, data and control.
    fn start(soft: &SoftTpm) -> Self {
        let sent = Arc::new(Mutex::new(Vec::new()));
        loop {
            let data = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = data.local_addr().unwrap().port();
            let Ok(control) = TcpListener::bind(("127.0.0.1", port + 1)) else {
                continue;
            };
            let log = Arc::clone(&sent);
            forward(data, soft.port, move |bytes| {
                log.lock().unwrap().extend_from_slice(bytes);
            });
            forward(control, soft.port + 1, |_| {});
            return Self {
                tcti: format!("swtpm:host=127.0.0.1,port={port}"),
                sent,
            };
        }
    }

    /// Whether `needle` is anywhere in what was sent.
    fn saw(&self, needle: &[u8]) -> bool {
        self.sent
            .lock()
            .unwrap()
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// How many bytes were sent.
    fn size(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

#[test]
fn a_plain_password_session_puts_the_value_in_the_stream() {
    let Some(soft) = SoftTpm::start() else { return };
    let recorder = Recorder::start(&soft);
    let value = [0xA5_u8; AUTH_BYTES];
    let mut context = Context::new(recorder.tcti.parse::<TctiNameConf>().unwrap()).unwrap();
    let template = || {
        create_restricted_decryption_rsa_public(
            SymmetricDefinitionObject::AES_128_CFB,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .unwrap()
    };
    context
        .execute_with_session(Some(AuthSession::Password), |c| {
            let primary = c
                .create_primary(Hierarchy::Owner, template(), None, None, None, None)?
                .key_handle;
            c.create(
                primary,
                template(),
                Some(Auth::try_from(value.to_vec())?),
                None,
                None,
                None,
            )
        })
        .unwrap();
    assert!(
        recorder.saw(&value),
        "the control: the recorder must see a value sent in clear, or this test proves nothing"
    );
}

/// The key service with a recorder in front of its TPM, and three distinct values.
fn world() -> Option<(SoftTpm, Recorder, Tpm)> {
    let soft = SoftTpm::start()?;
    let recorder = Recorder::start(&soft);
    let tpm = linuxhello_tpm_provider::testing::open_when_ready(&recorder.tcti);
    Some((soft, recorder, tpm))
}

const OLD: [u8; AUTH_BYTES] = [0x5A; AUTH_BYTES];
const NEW: [u8; AUTH_BYTES] = [0x3C; AUTH_BYTES];
const WRONG: [u8; AUTH_BYTES] = [0xC3; AUTH_BYTES];

#[test]
fn tpm_sessions_encrypt_the_value_of_a_new_key() {
    let Some((_soft, recorder, mut tpm)) = world() else {
        return;
    };
    tpm.enrol(&OLD).unwrap();
    assert!(recorder.size() > 200, "the recorder saw almost nothing");
    assert!(
        !recorder.saw(&OLD),
        "the value of a new key crossed the TPM interface in clear"
    );
}

#[test]
fn tpm_sessions_encrypt_the_value_of_the_agent_key() {
    // ADR-0029, decision 4: the Agent key's password is a secret of the Agent, so it crosses the
    // TPM interface only encrypted, like a PIN.
    let Some((_soft, recorder, mut tpm)) = world() else {
        return;
    };
    tpm.make_agent_key(&OLD).unwrap();
    assert!(recorder.size() > 200, "the recorder saw almost nothing");
    assert!(
        !recorder.saw(&OLD),
        "the value of the Agent key crossed the TPM interface in clear"
    );
}

#[test]
fn tpm_sessions_keep_the_value_of_a_check_off_the_interface() {
    let Some((_soft, recorder, mut tpm)) = world() else {
        return;
    };
    let blobs = tpm.enrol(&OLD).unwrap();
    assert_eq!(tpm.verify(&blobs, &OLD), Ok(true));
    assert_eq!(tpm.verify(&blobs, &WRONG), Ok(false));
    for value in [&OLD, &WRONG] {
        assert!(
            !recorder.saw(value),
            "a value checked against the key crossed in clear"
        );
    }
}

#[test]
fn tpm_sessions_keep_both_values_of_a_change_off_the_interface() {
    let Some((_soft, recorder, mut tpm)) = world() else {
        return;
    };
    let blobs = tpm.enrol(&OLD).unwrap();
    let changed = tpm.change_auth(&blobs, &OLD, &NEW).unwrap();
    assert_eq!(tpm.verify(&changed, &NEW), Ok(true));
    for (name, value) in [("current", &OLD), ("new", &NEW)] {
        assert!(
            !recorder.saw(value),
            "the {name} value of a change crossed in clear"
        );
    }
}

/// Reads one TPM command or response from `stream`: the 10-byte header, whose bytes 2 to 6 are the
/// size of the whole frame, then the rest. `None` when the stream ends.
fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut frame = vec![0_u8; 10];
    stream.read_exact(&mut frame).ok()?;
    let size = u32::from_be_bytes(frame[2..6].try_into().unwrap()) as usize;
    frame.resize(size.max(10), 0);
    stream.read_exact(&mut frame[10..]).ok()?;
    Some(frame)
}

/// The big-endian number of four bytes at `at` in `frame`.
fn word(frame: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(frame[at..at + 4].try_into().unwrap())
}

/// The command codes this test reads, from the TPM 2.0 specification, part 2.
const CREATE_PRIMARY: u32 = 0x131;
const LOAD: u32 = 0x157;
const START_AUTH_SESSION: u32 = 0x176;
/// The handle that names no key.
const TPM_RH_NULL: u32 = 0x4000_0007;

/// What a client and a TPM said, command by command, as a proxy on the TPM interface sees it.
#[derive(Clone, Default)]
struct Dialogue(Arc<Mutex<Vec<Exchange>>>);

/// One command and the TPM's answer to it.
type Exchange = (Vec<u8>, Vec<u8>);

/// What the dialogue says about the keys that salted sessions.
#[derive(Debug, Default, PartialEq)]
struct Salts {
    /// Sessions whose salt was encrypted to the storage primary, whose public area is the one the
    /// TPM's answer to `CreatePrimary` named.
    to_the_primary: usize,
    /// Sessions whose salt was encrypted to the key loaded just before, whose public area is the one
    /// the client gave in `Load`, from the record on disk.
    to_the_loaded_key: usize,
    /// Sessions with no salt: the ones that load a key, which carry no authorisation value.
    unsalted: usize,
    /// Sessions salted to any other key.
    other: usize,
}

impl Dialogue {
    /// A proxy in front of `soft` that keeps every command with its answer; returns its TCTI string.
    fn start(&self, soft: &SoftTpm) -> String {
        let (target, log) = (soft.port, self.0.clone());
        loop {
            let data = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = data.local_addr().unwrap().port();
            let Ok(control) = TcpListener::bind(("127.0.0.1", port + 1)) else {
                continue;
            };
            forward(control, target + 1, |_| {});
            thread::spawn(move || {
                for mut client in data.incoming().flatten() {
                    let mut server = TcpStream::connect(("127.0.0.1", target)).unwrap();
                    while let Some(command) = read_frame(&mut client) {
                        server.write_all(&command).unwrap();
                        let Some(answer) = read_frame(&mut server) else {
                            break;
                        };
                        log.lock().unwrap().push((command, answer.clone()));
                        if client.write_all(&answer).is_err() {
                            break;
                        }
                    }
                }
            });
            return format!("swtpm:host=127.0.0.1,port={port}");
        }
    }

    /// Forgets everything said so far.
    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// Which key salted each session started since the last [`Self::clear`]. A command's first
    /// handle is at byte 10, and so is the handle a successful `CreatePrimary` or `Load` returns.
    fn salts(&self, primary: u32) -> Salts {
        let mut salts = Salts::default();
        let mut loaded = None;
        for (command, answer) in self.0.lock().unwrap().iter() {
            let succeeded = word(answer, 6) == 0;
            match word(command, 6) {
                LOAD if succeeded => loaded = Some(word(answer, 10)),
                START_AUTH_SESSION => match word(command, 10) {
                    TPM_RH_NULL => salts.unsalted += 1,
                    key if key == primary => salts.to_the_primary += 1,
                    key if Some(key) == loaded => salts.to_the_loaded_key += 1,
                    _ => salts.other += 1,
                },
                _ => {}
            }
        }
        salts
    }

    /// The handle of the storage primary the client made.
    fn primary(&self) -> u32 {
        let log = self.0.lock().unwrap();
        let (_, answer) = log
            .iter()
            .find(|(command, answer)| word(command, 6) == CREATE_PRIMARY && word(answer, 6) == 0)
            .expect("the client made a primary");
        word(answer, 10)
    }
}

#[test]
fn a_check_and_a_change_salt_their_session_to_the_key_the_record_names() {
    let Some(soft) = SoftTpm::start() else { return };
    let dialogue = Dialogue::default();
    let mut tpm = linuxhello_tpm_provider::testing::open_when_ready(&dialogue.start(&soft));
    let primary = dialogue.primary();
    // The control: a new key is made in a session salted to the primary, because there is no record
    // yet that could name the key to trust. It shows that the proxy reads the sessions right.
    dialogue.clear();
    let blobs = tpm.enrol(&OLD).unwrap();
    assert_eq!(
        dialogue.salts(primary),
        Salts {
            to_the_primary: 1,
            ..Salts::default()
        },
        "the control: an enrolment salts one session to the primary"
    );
    // A check and a change salt their session to the root key loaded from the record. An active
    // interposer on the TPM interface could have answered `CreatePrimary` with a key of its own and
    // opened a salt encrypted to it; it cannot answer `Load` with another key, because the TPM stack
    // compares the loaded key's name with the public area it was given (R-25, #367).
    dialogue.clear();
    assert_eq!(tpm.verify(&blobs, &OLD), Ok(true));
    assert_eq!(tpm.verify(&blobs, &WRONG), Ok(false));
    let changed = tpm.change_auth(&blobs, &OLD, &NEW).unwrap();
    assert_eq!(
        dialogue.salts(primary),
        Salts {
            to_the_loaded_key: 3,
            unsalted: 3,
            ..Salts::default()
        },
        "a check or a change salted its session to a key the record does not name"
    );
    assert_eq!(tpm.verify(&changed, &NEW), Ok(true));
}
