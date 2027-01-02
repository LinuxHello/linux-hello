//! `Reset` on a real private bus with a fake polkit and an in-memory stand-in for the PIN records:
//! who is asked, what is deleted, and what is kept (ADR-0003, ADR-0027 point 5). What a real
//! polkit and its dialog do is not tested here.

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use common::{call, connect, my_uid, next_within, pid, run, signals, Daemon};
use eggkeep_agent::agentkey::AgentKeyStore;
use eggkeep_agent::bus::polkit::Polkit;
use eggkeep_agent::bus::{serve_with_extras, Extras, PinChange};
use eggkeep_agent::credindex::CredentialIndex;
use eggkeep_agent::methods::pin::enrol::PinEnrolment;
use eggkeep_agent::methods::pin::tpm::{EnrolError, TpmVerifier};
use eggkeep_agent::methods::pin::{PinInbox, PinVerifier};
use eggkeep_agent::pinkdf::Params;
use eggkeep_agent::pinlock::service::{Limits, PinLockService};
use eggkeep_agent::pinlock::store::PinLockFile;
use eggkeep_agent::pinrecord::PinRecordStore;
use eggkeep_agent::policy::user_store::UserPolicyStore;
use eggkeep_agent::state::Config;
use eggkeep_tpm_provider::client::{ClientError, TpmClient};
use eggkeep_tpm_provider::server::Server;
use eggkeep_tpm_provider::testing::SoftTpm;
use zbus::connection::Builder;
use zbus::interface;
use zbus::OwnedVariant;

/// A stand-in for the PIN records: who has a PIN.
#[derive(Default)]
struct Records(Mutex<HashSet<u32>>);

impl PinEnrolment for Records {
    fn has_pin(&self, uid: u32) -> bool {
        self.0.lock().unwrap().contains(&uid)
    }
    fn tpm_is_software(&self) -> Option<bool> {
        Some(false)
    }
    fn set(&self, uid: u32, _pin: &[u8]) -> Result<(), EnrolError> {
        self.0.lock().unwrap().insert(uid);
        Ok(())
    }
    fn change(&self, _uid: u32, _old: &[u8], _new: &[u8], _h: u32) -> Result<(), EnrolError> {
        Err(EnrolError::WrongPin)
    }
    fn forget(&self, uid: u32) -> Result<(), EnrolError> {
        self.0.lock().unwrap().remove(&uid);
        Ok(())
    }
}

/// Each check polkit was asked: subject kind, connection name, action, flags.
type Asked = Arc<Mutex<Vec<(String, String, String, u32)>>>;

/// What the fake polkit answers.
#[derive(Clone, Copy)]
enum Says {
    Yes,
    No,
    Dismissed,
}

/// The fake authority: answers every check the same and logs who and what was asked.
struct Authority {
    says: Says,
    asked: Asked,
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    async fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedVariant>),
        action: String,
        _details: HashMap<String, String>,
        flags: u32,
        _cancel: String,
    ) -> (bool, bool, HashMap<String, String>) {
        let name = subject
            .1
            .get("name")
            .and_then(|v| String::try_from(v.clone()).ok())
            .unwrap_or_default();
        self.asked
            .lock()
            .unwrap()
            .push((subject.0, name, action, flags));
        let mut details = HashMap::new();
        match self.says {
            Says::Yes => (true, false, details),
            Says::No => (false, false, details),
            Says::Dismissed => {
                details.insert("polkit.dismissed".to_string(), "true".to_string());
                (false, false, details)
            }
        }
    }
}

/// Another user, whose passkeys a reset must leave alone.
const OTHER_UID: u32 = 4_000_000;

/// Gives `uid` a list of passkeys; what is in it does not matter to a reset.
fn store_index(index: &CredentialIndex, uid: u32) {
    let path = index.path(uid);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "version = 1\n").unwrap();
}

/// The Agent with a reset path, a fake polkit that `says` (or none), and a user with a PIN.
struct World {
    daemon: Daemon,
    _service: zbus::Connection,
    _polkit: Option<zbus::Connection>,
    records: Arc<Records>,
    asked: Asked,
    index: Arc<CredentialIndex>,
    _dir: tempfile::TempDir,
}

async fn agent_with(says: Option<Says>) -> World {
    let records = Arc::new(Records::default());
    records.0.lock().unwrap().insert(my_uid());
    agent_over(says, Arc::clone(&records) as Arc<dyn PinEnrolment>, records).await
}

/// As [`agent_with`], with the PIN kept by `enrolment`; `records` is what the world shows.
async fn agent_over(
    says: Option<Says>,
    enrolment: Arc<dyn PinEnrolment>,
    records: Arc<Records>,
) -> World {
    let daemon = Daemon::start();
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let asked: Asked = Arc::new(Mutex::new(Vec::new()));
    let polkit = match says {
        Some(says) => Some(
            Builder::address(daemon.address.as_str())
                .name("org.freedesktop.PolicyKit1")
                .serve_at(
                    "/org/freedesktop/PolicyKit1/Authority",
                    Authority {
                        says,
                        asked: Arc::clone(&asked),
                    },
                )
                .build()
                .await
                .expect("serve the fake polkit"),
        ),
        None => None,
    };
    let lock = Arc::new(PinLockService::start(
        PinLockFile::new(dir.path().join("pinlock.toml"), my_uid()),
        Limits {
            max_attempts: 2,
            lockout_secs: 600,
            max_lockout_secs: 86_400,
        },
    ));
    let index = Arc::new(CredentialIndex::new(dir.path().join("users"), my_uid()));
    for uid in [my_uid(), OTHER_UID] {
        store_index(&index, uid);
    }
    let service = serve_with_extras(
        Builder::address(daemon.address.as_str()),
        Config::new(vec![]),
        Some(UserPolicyStore::new(dir.path().join("users"))),
        Extras {
            pin_lock: Some(lock),
            pin_change: Some(PinChange {
                inbox: Arc::new(PinInbox::default()),
                enrolment,
            }),
            polkit: Some(Polkit::on_bus(daemon.address.clone())),
            credential_index: Some(Arc::clone(&index)),
            ..Extras::default()
        },
    )
    .await
    .expect("serve the Agent");
    World {
        daemon,
        _service: service,
        _polkit: polkit,
        records,
        asked,
        index,
        _dir: dir,
    }
}

/// Opens a prompt for the caller, resets on it and returns the `(result, reason)` of `Result`.
async fn reset(client: &zbus::Connection) -> (String, String) {
    let id = pid("reset");
    call(client, "OpenPrompt", &(id.as_str(), i64::from(my_uid())))
        .await
        .expect("open");
    call(client, "Subscribe", &(id.as_str(),))
        .await
        .expect("subscribe");
    let mut heard = signals(client, "Result").await;
    call(client, "Reset", &(id.as_str(),))
        .await
        .expect("reset starts");
    let signal = next_within(&mut heard, 5_000).await.expect("a Result");
    let (_p, result, reason, _s): (String, String, String, u32) =
        signal.body().deserialize().unwrap();
    (result, reason)
}

#[test]
fn reset_needs_polkit_or_root() {
    run(async {
        // polkit says no: nothing is deleted.
        let world = agent_with(Some(Says::No)).await;
        let client = connect(&world.daemon).await;
        assert_eq!(
            reset(&client).await,
            ("failure".to_string(), "not-recognised".to_string())
        );
        assert!(world.records.has_pin(my_uid()));
        assert!(world.index.path(my_uid()).exists());
        // polkit was asked about this connection, for the reset action, with the dialog allowed.
        let asked = world.asked.lock().unwrap().clone();
        let me = client.unique_name().unwrap().to_string();
        assert_eq!(
            asked,
            [(
                "system-bus-name".to_string(),
                me,
                "io.github.Eggkeep.reset".to_string(),
                1
            )]
        );

        // The person closed the dialog: cancelled, nothing deleted.
        let world = agent_with(Some(Says::Dismissed)).await;
        let client = connect(&world.daemon).await;
        assert_eq!(reset(&client).await.0, "cancelled");
        assert!(world.records.has_pin(my_uid()));
        assert!(world.index.path(my_uid()).exists());

        // No polkit on the bus: a failure, nothing deleted.
        let world = agent_with(None).await;
        let client = connect(&world.daemon).await;
        assert_eq!(reset(&client).await.0, "failure");
        assert!(world.records.has_pin(my_uid()));
        assert!(world.index.path(my_uid()).exists());
    });
}

#[test]
fn reset_deletes_what_adr_0003_says_and_nothing_else() {
    run(async {
        let world = agent_with(Some(Says::Yes)).await;
        let client = connect(&world.daemon).await;
        let policy = "[methods]\nbiometrics_allowed = false\n";
        // A change over the bus needs the PIN (ADR-0018, amendment of 2026-12-06): the layer is
        // stored beside the Agent, through the same store.
        UserPolicyStore::new(world._dir.path().join("users"))
            .set(my_uid(), policy)
            .expect("store the layer");
        assert_eq!(reset(&client).await.0, "success");
        // The PIN record and its key are gone, and so is the list of passkeys.
        assert!(!world.records.has_pin(my_uid()));
        assert!(!world.index.path(my_uid()).exists());
        // Another user's list stays.
        assert!(world.index.path(OTHER_UID).exists());
        // The person's own policy layer stays.
        let kept = call(&client, "GetUserPolicy", &()).await.expect("policy");
        let text: String = kept.body().deserialize().unwrap();
        assert!(text.contains("biometrics_allowed = false"), "{text}");
    });
}

#[test]
fn a_reset_that_cannot_delete_the_passkeys_fails_and_keeps_the_pin() {
    run(async {
        let world = agent_with(Some(Says::Yes)).await;
        // A directory in place of the list cannot be removed as a file.
        let path = world.index.path(my_uid());
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let client = connect(&world.daemon).await;
        assert_eq!(reset(&client).await.0, "failure");
        assert!(world.records.has_pin(my_uid()));
        // Once it can be deleted, a second reset finishes the work.
        std::fs::remove_dir(&path).unwrap();
        store_index(&world.index, my_uid());
        assert_eq!(reset(&client).await.0, "success");
        assert!(!path.exists() && !world.records.has_pin(my_uid()));
    });
}

/// P-17: the account password never unlocks a key. It reaches Eggkeep in two ways. Typed where
/// the PIN belongs it is a wrong PIN. Typed into polkit's dialog it allows a reset, which deletes
/// the PIN record and opens nothing: even a copy of the record made before the reset stays shut to a
/// match. On a software TPM, with the account password different from the PIN.
#[test]
fn account_password_never_unlocks_a_key() {
    const PIN: &[u8] = b"2468";
    const ACCOUNT_PASSWORD: &[u8] = b"correct horse battery staple";
    let Some(soft) = SoftTpm::start() else { return };
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let socket = dir.path().join("tpm.sock");
    let gid = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata("/proc/self").unwrap());
    let mut server = Server::bind(&socket, my_uid(), my_uid(), gid, soft.open()).unwrap();
    std::thread::spawn(move || while server.serve_one().is_ok() {});

    let client = TpmClient::new(&socket);
    let (agent, _) = AgentKeyStore::new(dir.path().join("agent-key.toml"), my_uid())
        .load_or_make(|auth| client.make_agent_key(auth))
        .unwrap();
    let agent = Arc::new(agent);
    let store = || PinRecordStore::new(dir.path().join("users"), my_uid());
    let verifier = TpmVerifier::new(store(), &socket)
        .with_params(Params::MINIMUM)
        .with_agent_key(Arc::clone(&agent));
    verifier.enrol(my_uid(), PIN).unwrap();
    let copy = store().load(my_uid()).unwrap().unwrap();
    let unlock = copy.unlock.expect("an unlock index").unlock;
    let by_match = || {
        client.open_by_match(
            copy.blobs.clone(),
            unlock.clone(),
            agent.blobs.clone(),
            agent.password(),
        )
    };
    let match_opens = || by_match().unwrap();
    // The session locks: the Agent closes the window. The PIN opens it, so what follows can fail.
    let lock = || {
        client
            .close_window(
                copy.blobs.clone(),
                unlock.clone(),
                agent.blobs.clone(),
                agent.password(),
            )
            .unwrap();
        assert!(!match_opens(), "the window is closed");
    };
    lock();
    assert_eq!(verifier.verify_and_open(my_uid(), PIN, true), Ok(true));
    assert!(match_opens());
    lock();

    let typed = verifier.verify_and_open(my_uid(), ACCOUNT_PASSWORD, true);
    assert_eq!(typed, Ok(false), "a wrong PIN");
    assert!(!match_opens());

    let verifier = Arc::new(verifier);
    run(async {
        let enrolment = Arc::clone(&verifier) as Arc<dyn PinEnrolment>;
        let world = agent_over(Some(Says::Yes), enrolment, Arc::default()).await;
        let bus = connect(&world.daemon).await;
        assert_eq!(reset(&bus).await.0, "success");
    });
    assert!(!verifier.has_pin(my_uid()), "the reset deleted the record");
    assert_eq!(
        by_match(),
        Err(ClientError::Failed),
        "the reset took the unlock record out of the TPM, so a match opens nothing with a copy"
    );
}
