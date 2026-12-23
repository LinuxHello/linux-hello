//! The bridge's service: one request on a connection, answered from the passkey file (ADR-0035,
//! #659). The connection is mostly a pair of sockets; the program itself
//! refuses to start here, without its AppArmor profile (P-24), so its log line is taken from the
//! [`Outcome`] it prints.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::{Database, DatabaseKey};
use linuxhello_kpxc_bridge::database::Error;
use linuxhello_kpxc_bridge::server::{file_of, serve, take_connection, Outcome};
use linuxhello_kpxc_bridge::wire::{
    decode_answer, decode_request, encode_answer, encode_request, read_frame, write_frame, Answer,
    Listed, Named, Operation, Refusal, Request, MAX_ANSWER, MAX_PASSWORD, MAX_REQUEST,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const WEBSITE: &str = "example.org";
const HASH: [u8; 32] = [7; 32];
const LIMIT: Duration = Duration::from_secs(5);

/// A password for this run, long enough that it is in no answer by chance.
fn random_password() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A home directory with an empty passkey file that opens fast.
struct Home {
    directory: tempfile::TempDir,
    password: String,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            directory: tempfile::tempdir().unwrap(),
            password: random_password(),
        };
        let mut config = DatabaseConfig::default();
        config.kdf_config = KdfConfig::Aes { rounds: 1 };
        let mut bytes = Vec::new();
        Database::with_config(config)
            .save(&mut bytes, DatabaseKey::new().with_password(&home.password))
            .unwrap();
        std::fs::create_dir_all(home.path().parent().unwrap()).unwrap();
        std::fs::write(home.path(), bytes).unwrap();
        home
    }

    fn path(&self) -> PathBuf {
        file_of(Some(self.directory.path().into())).unwrap()
    }

    fn request(&self, operation: Operation) -> Vec<u8> {
        request(&self.password, operation)
    }

    /// Sends one request and returns the answer and how the bridge says it ended.
    fn ask(&self, operation: Operation) -> (Answer, Outcome) {
        let (answer, outcome) = exchange(&self.path(), &framed(&self.request(operation)));
        (decode_answer(&answer).unwrap(), outcome)
    }
}

fn request(password: &str, operation: Operation) -> Vec<u8> {
    let password = Zeroizing::new(password.to_owned());
    encode_request(&Request {
        password,
        operation,
    })
    .unwrap()
    .to_vec()
}

fn framed(body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    write_frame(&mut frame, body).unwrap();
    frame
}

/// Sends `bytes`, says that no more will come, and returns the one frame of the answer.
fn exchange(path: &Path, bytes: &[u8]) -> (Vec<u8>, Outcome) {
    let (mut agent, mut bridge) = UnixStream::pair().unwrap();
    std::thread::scope(|scope| {
        let served = scope.spawn(move || serve(&mut bridge, path, LIMIT));
        // The bridge may refuse, and close, before it has read everything.
        let _ = agent.write_all(bytes);
        let _ = agent.shutdown(std::net::Shutdown::Write);
        let answer = read_frame(&mut agent, MAX_ANSWER).unwrap().unwrap();
        assert_eq!(agent.read(&mut [0]).unwrap_or(0), 0, "one answer only");
        (answer.to_vec(), served.join().unwrap())
    })
}

fn list(website: &str) -> Operation {
    Operation::List {
        relying_party: website.into(),
    }
}

fn create() -> Operation {
    Operation::Create {
        relying_party: WEBSITE.into(),
        user_handle: b"user 1".to_vec(),
        user_name: "Ada".into(),
    }
}

fn authenticator_data() -> Vec<u8> {
    let mut data = Sha256::digest(WEBSITE.as_bytes()).to_vec();
    data.extend([0x1d, 0, 0, 0, 0]);
    data
}

fn sign(credential_id: &[u8]) -> Operation {
    Operation::Sign {
        relying_party: WEBSITE.into(),
        credential_id: credential_id.to_vec(),
        authenticator_data: authenticator_data(),
        client_data_hash: HASH,
    }
}

fn delete(credential_id: &[u8]) -> Operation {
    Operation::Delete {
        relying_party: WEBSITE.into(),
        credential_id: credential_id.to_vec(),
    }
}

#[test]
fn a_passkey_is_made_listed_used_and_deleted_over_the_socket() {
    let home = Home::new();
    let (answer, outcome) = home.ask(create());
    assert_eq!(outcome, Outcome::Done("create"));
    let Answer::Created {
        credential_id,
        public_key,
    } = answer
    else {
        panic!("{answer:?}")
    };
    let listed = Listed {
        credential_id: credential_id.clone(),
        user_handle: b"user 1".to_vec(),
        user_name: "Ada".into(),
        backup_eligible: true,
        backup_state: true,
    };
    assert_eq!(home.ask(list(WEBSITE)).0, Answer::Listed(vec![listed]));
    assert_eq!(home.ask(list("example.com")).0, Answer::Listed(vec![]));

    let (Answer::Signed(signature), _) = home.ask(sign(&credential_id)) else {
        panic!("no signature")
    };
    VerifyingKey::from_sec1_bytes(&public_key)
        .unwrap()
        .verify(
            &[&authenticator_data()[..], &HASH].concat(),
            &Signature::from_der(&signature).unwrap(),
        )
        .unwrap();

    assert_eq!(home.ask(delete(&credential_id)).0, Answer::Deleted);
    assert_eq!(home.ask(list(WEBSITE)).0, Answer::Listed(vec![]));
    assert_eq!(
        home.ask(sign(&credential_id)),
        (
            Answer::Refused(Refusal::NoSuchPasskey),
            Outcome::Refused("sign", Error::NoSuchPasskey)
        )
    );
}

/// P-10 for the service: see `docs/security/properties.md`.
#[test]
fn no_answer_and_no_log_line_holds_a_private_key_or_the_password() {
    let home = Home::new();
    let (made, first) = exchange(&home.path(), &framed(&home.request(create())));
    let Some(Answer::Created { credential_id, .. }) = decode_answer(&made) else {
        panic!("not made")
    };
    let file = std::fs::read(home.path()).unwrap();
    let database =
        Database::parse(&file, DatabaseKey::new().with_password(&home.password)).unwrap();
    let entry = database.iter_all_entries().next().unwrap();
    let pem = entry.get("KPEX_PASSKEY_PRIVATE_KEY_PEM").unwrap();
    let key = p256::SecretKey::from_pkcs8_pem(pem).unwrap().to_bytes();

    let mut said = made;
    said.extend(first.to_string().bytes());
    let good = home.request(sign(&credential_id));
    let requests = [
        home.request(list(WEBSITE)),
        good.clone(),
        home.request(sign(b"another")),
        home.request(delete(b"another")),
        request(&random_password(), list(WEBSITE)),
        good[..good.len() - 1].to_vec(),
    ];
    for body in requests {
        let (answer, outcome) = exchange(&home.path(), &framed(&body));
        said.extend(answer);
        said.extend(format!("{outcome} {outcome:?}").bytes());
    }
    let line = pem.lines().nth(1).unwrap();
    for secret in [
        &key[..],
        line.as_bytes(),
        b"PRIVATE KEY",
        home.password.as_bytes(),
    ] {
        assert!(!said.windows(secret.len()).any(|part| part == secret));
    }
}

#[test]
fn a_malformed_truncated_or_oversized_request_is_refused_and_changes_nothing() {
    let home = Home::new();
    let before = std::fs::read(home.path()).unwrap();
    let good = home.request(create());
    let refused = |bytes: &[u8], what: &str| {
        let (answer, outcome) = exchange(&home.path(), bytes);
        assert_eq!(answer, [Refusal::BadRequest as u8], "{what}");
        assert_eq!(outcome, Outcome::NotARequest, "{what}");
    };
    refused(&[], "nothing at all");
    refused(&[0, 0], "half a length");
    refused(&0_u32.to_be_bytes(), "an empty frame");
    refused(&framed(&good)[..40], "a frame cut short");
    refused(&framed(&vec![1; MAX_REQUEST + 1]), "a frame over the limit");
    refused(&u32::MAX.to_be_bytes(), "a length of 4 GiB");
    refused(
        &framed(&[good.clone(), vec![0]].concat()),
        "a byte too many",
    );
    // The decoder alone, for every place a request can be cut and for every first byte.
    for length in 0..good.len() {
        assert!(decode_request(&good[..length]).is_none(), "cut at {length}");
    }
    for operation in (0..=u8::MAX).filter(|operation| *operation != good[0]) {
        let mut other = good.clone();
        other[0] = operation;
        assert!(decode_request(&other).is_none(), "operation {operation}");
    }
    assert_eq!(std::fs::read(home.path()).unwrap(), before);
}

#[test]
fn a_connection_that_sends_no_whole_request_ends_at_the_limit() {
    let home = Home::new();
    let limit = Duration::from_millis(300);
    for trickle in [false, true] {
        let (mut agent, mut bridge) = UnixStream::pair().unwrap();
        let started = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                // A request of 64 bytes is announced; a byte now and then does not buy more time.
                if trickle {
                    agent.write_all(&64_u32.to_be_bytes()).unwrap();
                }
                while trickle && agent.write_all(&[0]).is_ok() {
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = agent.read(&mut [0]);
            });
            let outcome = serve(&mut bridge, &home.path(), limit);
            assert!(matches!(outcome, Outcome::NothingCame(_)), "{outcome:?}");
            assert!(started.elapsed() >= limit);
            assert!(started.elapsed() < limit * 5);
            drop(bridge);
        });
    }
}

/// P-84: see `docs/security/properties.md`.
#[test]
fn the_bridge_serves_one_fixed_file_that_no_request_names() {
    let path = file_of(Some("/home/ada".into())).unwrap();
    assert_eq!(
        path,
        Path::new("/home/ada/.local/share/linuxhello/passkeys.kdbx")
    );
    for home in [None, Some(""), Some("ada"), Some("../ada")] {
        assert_eq!(file_of(home.map(Into::into)), None, "{home:?}");
    }
    // A website whose name is a path is a name in the file, and never a file.
    let home = Home::new();
    let elsewhere = Home::new();
    let name = elsewhere.path().to_str().unwrap().to_owned();
    assert_eq!(home.ask(list(&name)).0, Answer::Listed(vec![]));
    let before = std::fs::read(elsewhere.path()).unwrap();
    home.ask(Operation::Create {
        relying_party: name,
        user_handle: vec![1],
        user_name: "../../other.kdbx".into(),
    });
    assert_eq!(std::fs::read(elsewhere.path()).unwrap(), before);
    let files = std::fs::read_dir(home.path().parent().unwrap()).unwrap();
    assert_eq!(files.count(), 1);
}

#[test]
fn a_refusal_says_which_kind_it_is() {
    let home = Home::new();
    let bytes = framed(&request(&random_password(), list(WEBSITE)));
    let (answer, _) = exchange(&home.path(), &bytes);
    assert_eq!(answer, [Refusal::WrongPassword as u8]);
    std::fs::write(home.path(), b"not a database").unwrap();
    assert_eq!(home.ask(list(WEBSITE)).0, Answer::Refused(Refusal::Failed));
    std::fs::remove_file(home.path()).unwrap();
    assert_eq!(home.ask(list(WEBSITE)).0, Answer::Refused(Refusal::NoFile));
    assert!(!home.path().exists(), "a request does not make the file");
}

/// The permission bits of `path`.
fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// See `docs/security/properties.md`.
#[test]
fn a_passkey_file_is_made_only_where_there_is_none() {
    let home = Home::new();
    let directory = home.path().parent().unwrap().to_owned();
    std::fs::remove_dir_all(&directory).unwrap();
    let made = home.ask(Operation::SetUp);
    assert_eq!(made, (Answer::Ready, Outcome::Done("set-up")));
    assert_eq!((mode(&directory), mode(&home.path())), (0o700, 0o600));
    assert_eq!(home.ask(list(WEBSITE)).0, Answer::Listed(vec![]));

    // Once there is a file, setting up again changes no byte of it, passkeys included.
    home.ask(create());
    let before = std::fs::read(home.path()).unwrap();
    assert_eq!(home.ask(Operation::SetUp).0, Answer::Ready);
    assert_eq!(std::fs::read(home.path()).unwrap(), before);
}

#[test]
fn a_password_that_does_not_open_the_file_is_refused_and_changes_nothing() {
    let home = Home::new();
    let before = std::fs::read(home.path()).unwrap();
    let bytes = framed(&request(&random_password(), Operation::SetUp));
    let (answer, outcome) = exchange(&home.path(), &bytes);
    assert_eq!(answer, [Refusal::WrongPassword as u8]);
    assert_eq!(outcome, Outcome::Refused("set-up", Error::WrongPassword));
    assert_eq!(std::fs::read(home.path()).unwrap(), before);
}

/// P-79 for setting up: see `docs/security/properties.md`.
#[test]
fn a_file_with_something_besides_passkeys_is_not_set_up() {
    let home = Home::new();
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1 };
    let mut database = Database::with_config(config);
    database
        .root_mut()
        .add_entry()
        .set_protected("Password", "a password of the person");
    let mut bytes = Vec::new();
    let key = DatabaseKey::new().with_password(&home.password);
    database.save(&mut bytes, key).unwrap();
    std::fs::write(home.path(), &bytes).unwrap();
    let refused = Answer::Refused(Refusal::NotOnlyPasskeys);
    assert_eq!(home.ask(Operation::SetUp).0, refused);
    assert_eq!(std::fs::read(home.path()).unwrap(), bytes);
}

#[test]
fn nothing_above_the_files_own_directory_is_made() {
    let home = Home::new();
    let share = home.path().ancestors().nth(2).unwrap().to_owned();
    std::fs::remove_dir_all(&share).unwrap();
    let refused = Answer::Refused(Refusal::Failed);
    assert_eq!(home.ask(Operation::SetUp).0, refused);
    assert!(!share.exists());
}

#[test]
fn every_message_has_one_encoding_and_stays_within_its_limit() {
    let password = random_password();
    for operation in [
        Operation::SetUp,
        Operation::ListAll,
        list(WEBSITE),
        create(),
        sign(&[1; 32]),
        delete(&[1; 32]),
    ] {
        let body = request(&password, operation.clone());
        let again = decode_request(&body).unwrap();
        assert_eq!(again.operation, operation);
        assert!(again.password.as_str() == password);
    }
    let sized = |length: usize| {
        encode_request(&Request {
            password: Zeroizing::new(password.repeat(5)[..length].to_owned()),
            operation: list(WEBSITE),
        })
    };
    assert!(sized(0).is_none());
    assert!(sized(MAX_PASSWORD + 1).is_none());
    // The buffer was sized first, so it never moved and left no copy of the password.
    let body = sized(MAX_PASSWORD).unwrap();
    assert_eq!(body.len(), body.capacity());

    let passkey = Listed {
        credential_id: vec![1; 32],
        user_handle: vec![],
        user_name: "\u{1f511}".into(),
        backup_eligible: true,
        backup_state: false,
    };
    let named = Named {
        relying_party_hash: [2; 32],
        credential_id: vec![1; 32],
        user_name: "\u{1f511}".into(),
        created_at: 1_700_000_000,
    };
    for answer in [
        Answer::Listed(vec![]),
        Answer::Listed(vec![passkey.clone(), passkey.clone()]),
        Answer::AllListed(vec![]),
        Answer::AllListed(vec![named.clone(), named.clone()]),
        Answer::Created {
            credential_id: vec![1; 32],
            public_key: [4; 65],
        },
        Answer::Signed(vec![0x30; 70]),
        Answer::Deleted,
        Answer::Ready,
        Answer::Refused(Refusal::Failed),
    ] {
        let body = encode_answer(&answer).unwrap();
        assert_eq!(decode_answer(&body), Some(answer));
        for length in 0..body.len() {
            assert_eq!(decode_answer(&body[..length]), None, "cut at {length}");
        }
        assert_eq!(decode_answer(&[body, vec![0]].concat()), None);
    }
    assert_eq!(decode_answer(&[7]), None, "an unknown status");
    assert_eq!(encode_answer(&Answer::Listed(vec![passkey; 2000])), None);
}

/// Makes a passkey for `website` and returns its credential ID.
fn made_for(home: &Home, website: &str, account: &str) -> Vec<u8> {
    let (answer, _) = home.ask(Operation::Create {
        relying_party: website.into(),
        user_handle: account.as_bytes().to_vec(),
        user_name: account.into(),
    });
    let Answer::Created { credential_id, .. } = answer else {
        panic!("{answer:?}")
    };
    credential_id
}

#[test]
fn the_whole_list_names_every_passkey_by_hash_id_account_and_date() {
    let home = Home::new();
    assert_eq!(
        home.ask(Operation::ListAll),
        (Answer::AllListed(vec![]), Outcome::Done("list-all"))
    );
    let now = || {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        since.unwrap().as_secs()
    };
    let started = now();
    let mut expected: Vec<([u8; 32], Vec<u8>, String)> = [
        (WEBSITE, "ada@home"),
        (WEBSITE, "ada@work"),
        ("bank.example", "ada"),
    ]
    .map(|(website, account)| {
        let hash = Sha256::digest(website.as_bytes()).into();
        (hash, made_for(&home, website, account), account.to_owned())
    })
    .into();
    let before = std::fs::read(home.path()).unwrap();
    let Answer::AllListed(listed) = home.ask(Operation::ListAll).0 else {
        panic!("no list")
    };
    for named in &listed {
        assert!((started..=now()).contains(&named.created_at), "{named:?}");
    }
    let mut listed: Vec<_> = listed
        .into_iter()
        .map(|named| {
            (
                named.relying_party_hash,
                named.credential_id,
                named.user_name,
            )
        })
        .collect();
    listed.sort();
    expected.sort();
    assert_eq!(listed, expected);
    assert_eq!(
        std::fs::read(home.path()).unwrap(),
        before,
        "nothing is written"
    );
}

#[test]
fn the_whole_list_holds_no_website_and_no_key() {
    let home = Home::new();
    made_for(&home, "bank.example", "ada@home");
    let (answer, outcome) = exchange(&home.path(), &framed(&home.request(Operation::ListAll)));
    // The heading, the hash, an ID of 32 bytes, the name and the date: there is no room for a key.
    assert_eq!(answer.len(), 4 + 32 + (2 + 32) + (2 + "ada@home".len()) + 8);
    let logged = format!("{outcome} {outcome:?}").into_bytes();
    let said = [&answer[..], &logged].concat();
    for secret in ["bank.example", "PRIVATE KEY", &home.password] {
        assert!(!said.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
    let name = b"ada@home";
    assert!(!logged.windows(name.len()).any(|w| w == name), "in the log");
}

#[test]
fn a_list_that_does_not_fit_is_refused_and_not_cut() {
    let named = |id: usize| Named {
        relying_party_hash: [2; 32],
        credential_id: vec![1; id],
        user_name: String::new(),
        created_at: 0,
    };
    // Up to the limit and one byte over it, after four bytes of heading and 44 beside each ID.
    let fits = MAX_ANSWER - 4 - 44;
    assert!(encode_answer(&Answer::AllListed(vec![named(fits)])).is_some());
    assert!(encode_answer(&Answer::AllListed(vec![named(fits + 1)])).is_none());
    assert!(encode_answer(&Answer::AllListed(vec![named(32); 1000])).is_none());
}

#[test]
fn one_start_takes_one_connection_and_leaves_the_next_waiting() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("bridge.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let mut first = UnixStream::connect(&path).unwrap();
    let mut second = UnixStream::connect(&path).unwrap();
    first.write_all(b"1").unwrap();
    second.write_all(b"2").unwrap();
    for expected in [b"1", b"2"] {
        let mut taken = take_connection(listener.try_clone().unwrap().into()).unwrap();
        let mut byte = [0];
        taken.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, expected);
    }
    // A connection instead of the socket, or a file, is not what the unit passes.
    let (one, _other) = UnixStream::pair().unwrap();
    assert!(take_connection(one.into()).is_err());
    assert!(take_connection(std::fs::File::open("/dev/null").unwrap().into()).is_err());
}
