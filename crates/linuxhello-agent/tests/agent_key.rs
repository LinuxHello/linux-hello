//! The Agent's own TPM key A (ADR-0029, decision 4): made once through the provider with a random
//! password, kept in a file only the Agent's user can read, reused after a restart, and made again
//! when the file is missing or cannot be trusted.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use linuxhello_agent::agentkey::{
    AgentKey, AgentKeyError, AgentKeySlot, AgentKeyStore, NoKey, Origin,
};
use linuxhello_tpm_provider::client::{ClientError, TpmClient};
use linuxhello_tpm_provider::server::Server;
use linuxhello_tpm_provider::testing::SoftTpm;
use linuxhello_tpm_provider::wire::{Auth, Blobs};

/// The user id of this test: "the Agent", who owns every file.
fn me() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

/// The group id of this test, which stands for the Agent's group.
fn my_gid() -> u32 {
    fs::metadata("/proc/self").unwrap().gid()
}

/// A temporary directory only its owner can use.
fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("a temporary directory")
}

/// A provider on a thread over a software TPM, and a state directory for the Agent.
struct World {
    client: TpmClient,
    state: tempfile::TempDir,
    _soft: SoftTpm,
    _dir: tempfile::TempDir,
    _stop: mpsc::Sender<()>,
}

impl World {
    fn path(&self) -> PathBuf {
        self.state.path().join("agent-key.toml")
    }

    fn store(&self) -> AgentKeyStore {
        AgentKeyStore::new(self.path(), me())
    }

    fn make(&self) -> impl FnOnce(Auth) -> Result<Blobs, ClientError> + '_ {
        |auth| self.client.make_agent_key(auth)
    }

    fn load_or_make(&self) -> (AgentKey, Origin) {
        self.store().load_or_make(self.make()).unwrap()
    }
}

fn world() -> Option<World> {
    let soft = SoftTpm::start()?;
    let dir = private_tempdir();
    let socket = dir.path().join("tpm.sock");
    let mut server = Server::bind(&socket, me(), me(), my_gid(), soft.open()).unwrap();
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
            let _ = server.serve_one();
        }
    });
    Some(World {
        client: TpmClient::new(&socket),
        state: private_tempdir(),
        _soft: soft,
        _dir: dir,
        _stop: stop,
    })
}

/// A `make` that must not be called.
fn never(_: Auth) -> Result<Blobs, ClientError> {
    panic!("the stored key must be reused, not made again")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `path` holds a key a fresh store reuses.
fn kept(path: &Path) -> bool {
    matches!(
        AgentKeyStore::new(path, me()).load_or_make(never),
        Ok((_, Origin::Kept))
    )
}

#[test]
fn the_agent_key_password_is_in_a_file_only_the_agents_user_can_read() {
    let Some(w) = world() else { return };
    let (_, origin) = w.load_or_make();
    assert_eq!(origin, Origin::Made);
    let meta = fs::symlink_metadata(w.path()).unwrap();
    assert!(meta.file_type().is_file());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), me());
}

#[test]
fn a_restart_reuses_the_agent_key() {
    let Some(w) = world() else { return };
    let (first, _) = w.load_or_make();
    let (again, origin) = AgentKeyStore::new(w.path(), me())
        .load_or_make(never)
        .unwrap();
    assert_eq!(origin, Origin::Kept);
    assert_eq!(again.blobs, first.blobs);
    assert_eq!(*again.password(), *first.password());
}

#[test]
fn a_lost_agent_key_is_made_again() {
    let Some(w) = world() else { return };
    let (first, _) = w.load_or_make();
    fs::remove_file(w.path()).unwrap();
    let (again, origin) = w.load_or_make();
    assert_eq!(origin, Origin::Made);
    assert_ne!(again.blobs.public, first.blobs.public);
}

#[test]
fn a_damaged_agent_key_file_is_replaced() {
    let Some(w) = world() else { return };
    w.load_or_make();
    let valid = fs::read_to_string(w.path()).unwrap();

    // (a) Not TOML.
    fs::write(w.path(), "this is not toml [").unwrap();
    assert_eq!(w.load_or_make().1, Origin::Made, "text that is not TOML");
    assert!(kept(&w.path()));

    // (b) A valid file that others can read.
    fs::write(w.path(), &valid).unwrap();
    fs::set_permissions(w.path(), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(w.load_or_make().1, Origin::Made, "a file others can read");
    assert!(kept(&w.path()));

    // (c) A password one byte short.
    let text = fs::read_to_string(w.path()).unwrap();
    let short: String = text
        .lines()
        .map(|line| {
            if let Some(value) = line.strip_prefix("password = \"") {
                format!("password = \"{}\"", &value[..value.len() - 3])
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(short, text, "the file has a password line");
    fs::write(w.path(), short).unwrap();
    fs::set_permissions(w.path(), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(w.load_or_make().1, Origin::Made, "a short password");
    assert!(kept(&w.path()));
}

#[test]
fn a_link_at_the_agent_key_path_is_not_followed() {
    let Some(w) = world() else { return };
    w.load_or_make();
    let elsewhere = w.state.path().join("elsewhere.toml");
    fs::rename(w.path(), &elsewhere).unwrap();
    let before = fs::read(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, w.path()).unwrap();
    assert_eq!(w.load_or_make().1, Origin::Made);
    assert!(fs::symlink_metadata(w.path())
        .unwrap()
        .file_type()
        .is_file());
    assert_eq!(fs::read(&elsewhere).unwrap(), before);
}

#[test]
fn a_failed_make_stores_nothing() {
    let Some(w) = world() else { return };
    let outcome = w.store().load_or_make(|_| Err(ClientError::Failed));
    assert_eq!(
        outcome.map(|(_, origin)| origin),
        Err(AgentKeyError::Tpm(ClientError::Failed))
    );
    assert!(!w.path().exists());
}

#[test]
fn the_agent_key_password_never_appears_in_debug_output() {
    let Some(w) = world() else { return };
    let (key, _) = w.load_or_make();
    let password = key.password();
    let shown = format!("{key:?}");
    assert!(!shown.contains(&hex(&password[..])), "{shown}");
    assert!(!shown.contains(&format!("{:?}", &password[..])), "{shown}");
    assert!(!shown.contains(&format!("{:?}", *password)), "{shown}");
}

#[test]
fn each_agent_key_has_its_own_random_password() {
    let Some(w) = world() else { return };
    let (first, _) = w.load_or_make();
    let other = private_tempdir();
    let (second, _) = AgentKeyStore::new(other.path().join("agent-key.toml"), me())
        .load_or_make(w.make())
        .unwrap();
    assert_ne!(*first.password(), *second.password());
    assert_ne!(*first.password(), [0_u8; 32]);
    assert_ne!(*second.password(), [0_u8; 32]);
}

/// Serves `soft` at `socket` on a thread, once `after` has passed, as a provider whose TPM is slow.
fn serve_late(soft: &SoftTpm, socket: &Path, after: Duration) -> mpsc::Sender<()> {
    let (tpm, socket) = (soft.open(), socket.to_path_buf());
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        std::thread::sleep(after);
        let mut server = Server::bind(&socket, me(), me(), my_gid(), tpm).unwrap();
        while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
            let _ = server.serve_one();
        }
    });
    stop
}

#[test]
fn the_agent_gets_its_key_from_a_provider_that_starts_late() {
    // #753: longer than the three seconds after which the Agent once gave up until its next start.
    let Some(soft) = SoftTpm::start() else { return };
    let dir = private_tempdir();
    let socket = dir.path().join("tpm.sock");
    let _stop = serve_late(&soft, &socket, Duration::from_secs(4));
    let store = AgentKeyStore::new(dir.path().join("agent-key.toml"), me());
    let started = Instant::now();
    let slot = Arc::new(AgentKeySlot::new(store, &socket));
    Arc::clone(&slot).keep_trying();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the Agent does not wait for it"
    );
    assert!(slot.get().is_none());
    while slot.get().is_none() && started.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(slot.get().is_some(), "without a restart");
    assert!(kept(&dir.path().join("agent-key.toml")), "and it is stored");
}

#[test]
fn a_slot_has_the_stored_agent_key_at_once() {
    let Some(w) = world() else { return };
    let (key, _) = w.load_or_make();
    // Nobody answers at this socket: the file is enough.
    let slot = AgentKeySlot::new(w.store(), w.state.path().join("none.sock"));
    assert_eq!(slot.get().map(|kept| (**kept).clone()), Some(key));
}

#[test]
fn a_provider_that_does_not_answer_has_refused_nothing() {
    let dir = private_tempdir();
    let store = AgentKeyStore::new(dir.path().join("agent-key.toml"), me());
    let slot = AgentKeySlot::new(store, dir.path().join("none.sock"))
        .with_patience(Duration::from_millis(600));
    assert_eq!(slot.get_or_make(), Err(NoKey::NotYet));
    let started = Instant::now();
    assert_eq!(slot.wait(), Err(NoKey::NotYet));
    assert!(started.elapsed() >= Duration::from_millis(600));
}

#[test]
fn a_key_that_cannot_be_stored_is_a_refusal() {
    let Some(w) = world() else { return };
    let dir = w.state.path().join("gone");
    let store = AgentKeyStore::new(dir.join("agent-key.toml"), me());
    let slot = AgentKeySlot::new(store, w._dir.path().join("tpm.sock"));
    assert_eq!(slot.get_or_make(), Err(NoKey::Refused));
    assert!(slot.get().is_none());
}

#[test]
fn two_that_ask_at_once_get_the_same_agent_key() {
    let Some(w) = world() else { return };
    let slot = AgentKeySlot::new(w.store(), w._dir.path().join("tpm.sock"));
    let (first, second) = std::thread::scope(|scope| {
        let one = scope.spawn(|| slot.get_or_make().unwrap());
        let two = scope.spawn(|| slot.get_or_make().unwrap());
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_eq!(first, second);
    assert_eq!(w.load_or_make().1, Origin::Kept);
}
