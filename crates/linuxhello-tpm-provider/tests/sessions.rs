//! The authorisation value never crosses the TPM interface in clear (ADR-0021, decision 3).
//!
//! A recording proxy sits between the key service and a software TPM and keeps every byte the
//! service sends. A control first shows that the method sees what it should: a plain password
//! session puts the value into the stream. Then enrolling, checking and changing a PIN through the
//! key service must leave neither the old nor the new value in it.
//!
//! A second proxy reads which key each session's salt is encrypted to: a check and a change must
//! use the root key named by the record, not the primary the TPM's answer named (R-25, #367).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use linuxhello_tpm_provider::keys::{Blobs, Credential, Tpm, AUTH_BYTES};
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
const CREATE: u32 = 0x153;
const OBJECT_CHANGE_AUTH: u32 = 0x150;
const HMAC: u32 = 0x155;
const LOAD: u32 = 0x157;
const SIGN: u32 = 0x15D;
const CONTEXT_LOAD: u32 = 0x161;
const FLUSH_CONTEXT: u32 = 0x165;
const START_AUTH_SESSION: u32 = 0x176;
/// The handle that names no key.
const TPM_RH_NULL: u32 = 0x4000_0007;

/// What a client and a TPM said, command by command, as a proxy on the TPM interface sees it.
#[derive(Clone, Default)]
struct Dialogue {
    /// Everything said since the client connected.
    log: Arc<Mutex<Vec<Exchange>>>,
    /// How much of it was said before the last [`Dialogue::clear`].
    before: Arc<AtomicUsize>,
}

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
    /// Sessions with no salt, which would protect nothing.
    unsalted: usize,
    /// Sessions salted to any other key.
    other: usize,
}

impl Dialogue {
    /// A proxy in front of `soft` that keeps every command with its answer; returns its TCTI string.
    fn start(&self, soft: &SoftTpm) -> String {
        let (target, log) = (soft.port, self.log.clone());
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

    /// Looks only at what is said from now on. The keys that are loaded stay known.
    fn clear(&self) {
        let said = self.log.lock().unwrap().len();
        self.before.store(said, Ordering::SeqCst);
    }

    /// The commands since the last [`Self::clear`], in order, each with what it did to the TPM.
    fn commands(&self) -> Vec<Command> {
        let mut keys: HashMap<u32, Key> = HashMap::new();
        let mut sessions: HashMap<u32, Salt> = HashMap::new();
        let mut commands = Vec::new();
        for (command, answer) in self.log.lock().unwrap().iter() {
            let code = word(command, 6);
            let succeeded = word(answer, 6) == 0;
            let mut starts = None;
            // The first handle of a command is at byte 10, and so is the handle an answer returns.
            // A handle is used again once its key is gone, so what it names is followed here.
            match code {
                CREATE_PRIMARY | CONTEXT_LOAD if succeeded => {
                    keys.insert(word(answer, 10), Key::Primary);
                }
                LOAD if succeeded => {
                    let under = keys.get(&word(command, 10)).copied();
                    let loaded = match under {
                        Some(Key::Primary) => Key::UnderThePrimary,
                        _ => Key::Deeper,
                    };
                    keys.insert(word(answer, 10), loaded);
                }
                START_AUTH_SESSION => {
                    let salt = match (word(command, 10), keys.get(&word(command, 10))) {
                        (TPM_RH_NULL, _) => Salt::None,
                        (_, Some(key)) => Salt::To(*key),
                        _ => Salt::ToAnUnknownKey,
                    };
                    starts = Some(salt);
                    sessions.insert(word(answer, 10), salt);
                }
                FLUSH_CONTEXT if succeeded => {
                    keys.remove(&word(command, 10));
                    sessions.remove(&word(command, 10));
                }
                _ => {}
            }
            let names_the_primary = [10, 14]
                .iter()
                .filter(|&&at| command.len() >= at + 4)
                .any(|&at| keys.get(&word(command, at)) == Some(&Key::Primary));
            commands.push(Command {
                code,
                names_the_primary: names_the_primary
                    || matches!(code, CREATE_PRIMARY | CONTEXT_LOAD),
                primary_is_loaded: keys.values().any(|key| *key == Key::Primary),
                salted_to: starts,
                encrypted_by: encrypting_session(command).and_then(|s| sessions.get(&s).copied()),
            });
        }
        commands.split_off(self.before.load(Ordering::SeqCst))
    }

    /// Which key salted each session started since the last [`Self::clear`].
    fn salts(&self) -> Salts {
        let mut salts = Salts::default();
        for command in self.commands() {
            match command.salted_to {
                None => {}
                Some(Salt::None) => salts.unsalted += 1,
                Some(Salt::To(Key::Primary)) => salts.to_the_primary += 1,
                Some(Salt::To(Key::UnderThePrimary)) => salts.to_the_loaded_key += 1,
                Some(Salt::To(Key::Deeper) | Salt::ToAnUnknownKey) => salts.other += 1,
            }
        }
        salts
    }
}

/// What a key in the TPM is, as the dialogue shows it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Key {
    /// The storage primary, made now or brought back from its saved context.
    Primary,
    /// A key loaded under the primary: here the root key, whose public half the client gave.
    UnderThePrimary,
    /// A key under the root key.
    Deeper,
}

/// What the salt of a new session is encrypted to.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Salt {
    /// There is no salt.
    None,
    /// This key.
    To(Key),
    /// A key whose loading was not seen.
    ToAnUnknownKey,
}

/// One command, as the dialogue shows it.
#[derive(Debug)]
struct Command {
    /// Its code.
    code: u32,
    /// Whether it makes, brings back or uses the storage primary.
    names_the_primary: bool,
    /// Whether the primary is loaded once it has run.
    primary_is_loaded: bool,
    /// The salt of the session it starts, if it starts one.
    salted_to: Option<Salt>,
    /// The salt of the session that encrypts its parameters, if one does.
    encrypted_by: Option<Salt>,
}

/// The HMAC session of `command` that encrypts its first parameter, the answer's, or both. The
/// authorisation area follows the handles of a command with the tag `TPM_ST_SESSIONS` (0x8002):
/// its size, then for each session a handle, a nonce, the attributes and an HMAC.
fn encrypting_session(command: &[u8]) -> Option<u32> {
    if command[..2] != [0x80, 0x02] {
        return None;
    }
    // Of the commands these tests send, only this one names two handles.
    let handles = if word(command, 6) == OBJECT_CHANGE_AUTH {
        2
    } else {
        1
    };
    let area = 10 + 4 * handles;
    let mut at = area + 4;
    let end = at + word(command, area) as usize;
    while at < end {
        let size = |at: usize| usize::from(u16::from_be_bytes([command[at], command[at + 1]]));
        let session = word(command, at);
        let attributes = at + 6 + size(at + 4);
        // Bit 5 is `decrypt` and bit 6 is `encrypt`.
        if command[attributes] & 0x60 != 0 {
            return Some(session);
        }
        at = attributes + 3 + size(attributes + 1);
    }
    None
}

/// A user's root key and a passkey, on a TPM whose every command is kept in the dialogue.
fn sign_in_world() -> Option<(SoftTpm, Dialogue, Tpm, Blobs, Credential)> {
    let soft = SoftTpm::start()?;
    let dialogue = Dialogue::default();
    let mut tpm = linuxhello_tpm_provider::testing::open_when_ready(&dialogue.start(&soft));
    let root = tpm.enrol(&OLD).unwrap();
    let passkey = tpm
        .make_credential(&root, None, &OLD, None, &WEBSITE)
        .unwrap()
        .unwrap();
    dialogue.clear();
    Some((soft, dialogue, tpm, root, passkey))
}

/// The hash of the website the passkey is for.
const WEBSITE: [u8; 32] = [1; 32];

/// What the provider does for a sign-in with the PIN: the signature, which checks the PIN too.
fn sign_in(tpm: &mut Tpm, root: &Blobs, passkey: &Credential) {
    let signed = tpm.sign_with_credential(
        root,
        None,
        &OLD,
        &passkey.site_key,
        &passkey.key,
        &WEBSITE,
        &[7; 32],
    );
    assert!(matches!(signed, Ok(Some(_))), "{signed:?}");
}

/// The most TPM commands of one sign-in. Through the kernel's resource manager each one costs
/// tens of milliseconds, so this is what makes a sign-in fast or slow (#688, spike 0154).
const COMMANDS_PER_SIGN_IN: usize = 12;

#[test]
fn a_sign_in_sends_few_tpm_commands() {
    let Some((_soft, dialogue, mut tpm, root, passkey)) = sign_in_world() else {
        return;
    };
    sign_in(&mut tpm, &root, &passkey);
    let codes: Vec<String> = dialogue
        .commands()
        .iter()
        .map(|command| format!("{:#x}", command.code))
        .collect();
    assert_eq!(codes.len(), COMMANDS_PER_SIGN_IN, "{codes:?}");
}

#[test]
fn the_storage_primary_is_loaded_only_while_a_command_names_it() {
    // The resource manager saves and restores every loaded key around each command.
    let Some((_soft, dialogue, mut tpm, root, passkey)) = sign_in_world() else {
        return;
    };
    sign_in(&mut tpm, &root, &passkey);
    let commands = dialogue.commands();
    assert!(commands.iter().any(|command| command.names_the_primary));
    for command in commands {
        assert!(
            command.names_the_primary || !command.primary_is_loaded,
            "the primary was loaded for nothing: {command:?}"
        );
    }
}

#[test]
fn every_command_with_a_secret_runs_in_a_salted_session() {
    let Some((_soft, dialogue, mut tpm, root, passkey)) = sign_in_world() else {
        return;
    };
    // A request that uses no key has the PIN checked on its own.
    assert_eq!(tpm.verify(&root, &OLD), Ok(true));
    sign_in(&mut tpm, &root, &passkey);
    // Making the child that proves the PIN, loading the keys under the root key, the keyed hash
    // that comes back as the passkey's password, and the signature.
    let protected: Vec<Command> = dialogue
        .commands()
        .into_iter()
        .filter(|command| match command.code {
            CREATE | HMAC | SIGN => true,
            LOAD => !command.names_the_primary,
            _ => false,
        })
        .collect();
    assert_eq!(protected.len(), 5, "{protected:?}");
    for command in protected {
        assert_eq!(
            command.encrypted_by,
            Some(Salt::To(Key::UnderThePrimary)),
            "not in a session salted to the root key: {command:?}"
        );
    }
}

#[test]
fn a_check_and_a_change_salt_their_session_to_the_key_the_record_names() {
    let Some(soft) = SoftTpm::start() else { return };
    let dialogue = Dialogue::default();
    let mut tpm = linuxhello_tpm_provider::testing::open_when_ready(&dialogue.start(&soft));
    // The control: a new key is made in a session salted to the primary, because there is no record
    // yet that could name the key to trust. It shows that the proxy reads the sessions right.
    dialogue.clear();
    let blobs = tpm.enrol(&OLD).unwrap();
    assert_eq!(
        dialogue.salts(),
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
        dialogue.salts(),
        Salts {
            to_the_loaded_key: 3,
            ..Salts::default()
        },
        "a check or a change salted its session to a key the record does not name"
    );
    assert_eq!(tpm.verify(&changed, &NEW), Ok(true));
}
