//! The CTAP2 members of `Agent1` (ADR-0033; #558) on a real private bus: who may call them, for
//! which key, which fields they accept, and how a cancel ends a pending request. The helper's
//! account is the test's own uid or another one; the held keys and the back end are stand-ins.
//! Security property (ADR-0033, decision 7): "the Agent serves a CTAP2 request only from the
//! helper's account, and only for a uid whose virtual key it asked for and has not removed."

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{call, connect, is_error, my_uid, next_within, run, signals, Daemon};
use linuxhello_agent::api::ApiError;
use linuxhello_agent::bus::ctap::{Answer, Cancel, Command, CtapBackend, Fields, Pending};
use linuxhello_agent::bus::{serve_with_extras, Extras};
use linuxhello_agent::state::Config;
use linuxhello_agent::vkey::KeyHolders;
use linuxhello_dbus::ctap_status;
use zbus::connection::Builder;
use zbus::{Connection, Variant};

const DENIED: &str = "io.github.LinuxHello.Error.Denied";
const INVALID: &str = "io.github.LinuxHello.Error.InvalidArgument";

/// Holds the keys of the listed uids.
struct Holds(Vec<u32>);

impl KeyHolders for Holds {
    fn holds(&self, uid: u32) -> bool {
        self.0.contains(&uid)
    }
}

/// A back end that counts its calls, says the request waits for the user, then waits for its
/// cancel token and records whether it fired.
#[derive(Default)]
struct Waits {
    calls: AtomicUsize,
    cancelled: AtomicBool,
}

impl CtapBackend for Waits {
    fn get_info(&self, _uid: u32) -> Fields {
        Fields::new()
    }

    fn answer(
        &self,
        _command: Command,
        _uid: u32,
        _params: &Fields,
        cancel: &Cancel,
        waiting: &dyn Fn(),
    ) -> Result<Answer, ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        waiting();
        if cancel.wait(Duration::from_secs(10)) {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        Ok((ctap_status::OK, Fields::new()))
    }
}

/// Serves the Agent with the helper's account, the held keys and, if given, the back end.
async fn serve(
    daemon: &Daemon,
    account: Option<u32>,
    held: Vec<u32>,
    backend: Option<Arc<dyn CtapBackend>>,
) -> Connection {
    serve_sharing(daemon, account, held, backend, None).await
}

/// As [`serve`], with the requests in flight shared with the test, as `main.rs` shares them with
/// the virtual key manager (#570).
async fn serve_sharing(
    daemon: &Daemon,
    account: Option<u32>,
    held: Vec<u32>,
    backend: Option<Arc<dyn CtapBackend>>,
    pending: Option<Pending>,
) -> Connection {
    serve_with_extras(
        Builder::address(daemon.address.as_str()),
        Config::new(vec![]),
        None,
        Extras {
            ctap_account: account,
            key_holders: Some(Arc::new(Holds(held))),
            ctap_backend: backend,
            ctap_pending: pending,
            ..Extras::default()
        },
    )
    .await
    .expect("serve the Agent")
}

/// A well-formed `authenticatorGetAssertion`, with `client_data_hash` of `hash` bytes.
fn assertion(hash: usize) -> HashMap<&'static str, Variant<'static>> {
    HashMap::from([
        ("rp_id", Variant::from("github.com")),
        ("client_data_hash", Variant::from(vec![7_u8; hash])),
    ])
}

/// A well-formed `authenticatorMakeCredential`.
fn creation() -> HashMap<&'static str, Variant<'static>> {
    let mut params = assertion(32);
    params.insert("user_id", Variant::from(vec![1_u8; 16]));
    params.insert("algorithms", Variant::from(vec![-7_i32]));
    params
}

/// Every `Ctap*` method of `uid`, each answered `name`.
async fn all_answer(client: &Connection, uid: u32, name: &str) {
    assert!(
        is_error(&call(client, "CtapGetInfo", &(uid,)).await, name),
        "CtapGetInfo"
    );
    assert!(
        is_error(
            &call(client, "CtapGetAssertion", &(uid, 1_u32, assertion(32))).await,
            name
        ),
        "CtapGetAssertion"
    );
    assert!(
        is_error(
            &call(client, "CtapMakeCredential", &(uid, 2_u32, creation())).await,
            name
        ),
        "CtapMakeCredential"
    );
    assert!(
        is_error(&call(client, "CtapCancel", &(uid, 1_u32)).await, name),
        "CtapCancel"
    );
}

#[test]
fn ctap_calls_are_refused_from_any_account_but_the_helpers() {
    let daemon = Daemon::start();
    run(async {
        let _service = serve(&daemon, Some(my_uid() + 1), vec![1000], None).await;
        all_answer(&connect(&daemon).await, 1000, DENIED).await;
    });
    let daemon = Daemon::start();
    run(async {
        let _service = serve(&daemon, None, vec![1000], None).await;
        all_answer(&connect(&daemon).await, 1000, DENIED).await;
    });
}

#[test]
fn a_ctap_request_for_a_uid_without_a_key_is_refused() {
    let daemon = Daemon::start();
    run(async {
        let _service = serve(&daemon, Some(my_uid()), vec![1000], None).await;
        let client = connect(&daemon).await;
        assert!(is_error(
            &call(&client, "CtapGetInfo", &(1001_u32,)).await,
            DENIED
        ));
        assert!(is_error(
            &call(
                &client,
                "CtapGetAssertion",
                &(1001_u32, 1_u32, assertion(32))
            )
            .await,
            DENIED
        ));
        assert!(is_error(
            &call(
                &client,
                "CtapMakeCredential",
                &(1001_u32, 2_u32, creation())
            )
            .await,
            DENIED
        ));
        // The key the Agent holds gets past the check; without a provider there is no passkey.
        let reply = call(
            &client,
            "CtapGetAssertion",
            &(1000_u32, 3_u32, assertion(32)),
        )
        .await
        .expect("the held key is served");
        let (status, _result): (u8, Fields) = reply.body().deserialize().expect("the answer");
        assert_eq!(status, ctap_status::NO_CREDENTIALS);
        assert!(call(&client, "CtapGetInfo", &(1000_u32,)).await.is_ok());
    });
}

#[test]
fn a_cancelled_ctap_request_ends_its_prompt() {
    let daemon = Daemon::start();
    let backend = Arc::new(Waits::default());
    run(async {
        let _service = serve(
            &daemon,
            Some(my_uid()),
            vec![1000],
            Some(Arc::clone(&backend) as Arc<dyn CtapBackend>),
        )
        .await;
        let (helper, canceller) = (connect(&daemon).await, connect(&daemon).await);
        let mut status = signals(&helper, "CtapStatus").await;
        let body = (1000_u32, 7_u32, assertion(32));
        let pending = call(&helper, "CtapGetAssertion", &body);
        let cancel = async {
            let signal = next_within(&mut status, 5000)
                .await
                .expect("CtapStatus: the request waits for the user");
            let (request, waiting): (u32, u8) = signal.body().deserialize().expect("the body");
            assert_eq!((request, waiting), (7, ctap_status::WAITS_FOR_USER));
            let sent = Instant::now();
            call(&canceller, "CtapCancel", &(1000_u32, 7_u32))
                .await
                .expect("the helper's account may cancel");
            sent
        };
        let (reply, sent) = futures_lite::future::zip(pending, cancel).await;
        let (answer, _): (u8, Fields) = reply
            .expect("the pending call answers")
            .body()
            .deserialize()
            .expect("the answer");
        assert_eq!(answer, ctap_status::KEEPALIVE_CANCEL);
        assert!(
            sent.elapsed() < Duration::from_secs(2),
            "{:?}",
            sent.elapsed()
        );
    });
    // The back end's wait ended with the cancel, so its prompt would close too.
    let until = Instant::now() + Duration::from_secs(2);
    while !backend.cancelled.load(Ordering::SeqCst) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(backend.cancelled.load(Ordering::SeqCst));
}

#[test]
fn a_removed_keys_pending_request_ends_with_0x2d() {
    let daemon = Daemon::start();
    let backend = Arc::new(Waits::default());
    let pending = Pending::default();
    run(async {
        let _service = serve_sharing(
            &daemon,
            Some(my_uid()),
            vec![1000],
            Some(Arc::clone(&backend) as Arc<dyn CtapBackend>),
            Some(pending.clone()),
        )
        .await;
        let helper = connect(&daemon).await;
        let mut status = signals(&helper, "CtapStatus").await;
        let body = (1000_u32, 7_u32, assertion(32));
        let call = call(&helper, "CtapGetAssertion", &body);
        let remove = async {
            next_within(&mut status, 5000)
                .await
                .expect("CtapStatus: the request waits for the user");
            // What the virtual key manager does before it calls RemoveKey (ADR-0033, decision 6).
            pending.end_key(1000);
        };
        let (reply, ()) = futures_lite::future::zip(call, remove).await;
        let (answer, _): (u8, Fields) = reply
            .expect("the pending call answers")
            .body()
            .deserialize()
            .expect("the answer");
        assert_eq!(answer, ctap_status::KEEPALIVE_CANCEL);
    });
}

#[test]
fn a_malformed_ctap_field_is_refused() {
    let daemon = Daemon::start();
    let backend = Arc::new(Waits::default());
    run(async {
        let _service = serve(
            &daemon,
            Some(my_uid()),
            vec![1000],
            Some(Arc::clone(&backend) as Arc<dyn CtapBackend>),
        )
        .await;
        let client = connect(&daemon).await;
        let short_hash = assertion(31);
        let mut unknown = assertion(32);
        unknown.insert("pin_auth", Variant::from(vec![0_u8; 16]));
        let mut empty_rp = assertion(32);
        empty_rp.insert("rp_id", Variant::from(""));
        for (name, params) in [
            ("a hash of 31 bytes", short_hash),
            ("an unknown key", unknown),
            ("an empty rp_id", empty_rp),
        ] {
            assert!(
                is_error(
                    &call(&client, "CtapGetAssertion", &(1000_u32, 1_u32, params)).await,
                    INVALID
                ),
                "{name}"
            );
        }
        let mut no_user = creation();
        no_user.remove("user_id");
        assert!(is_error(
            &call(&client, "CtapMakeCredential", &(1000_u32, 2_u32, no_user)).await,
            INVALID
        ));
    });
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        0,
        "the back end was not called"
    );
}

/// The whole life of a passkey prompt (#568): a `CtapGetAssertion` for the test's own uid, whose
/// key the Agent holds, with a back end that waits for the user. A watcher of that uid gets
/// `PromptStarted(_, "passkey")` and may read the prompt but not close it; the helper is told
/// nothing; after `CtapCancel` the subscriber gets `Closed` and the prompt is gone. Both tests
/// below run it, each for the property it names.
async fn passkey_prompt(daemon: &Daemon) {
    let backend = Arc::new(Waits::default());
    let uid = my_uid();
    let _service = serve(
        daemon,
        Some(uid),
        vec![uid],
        Some(Arc::clone(&backend) as Arc<dyn CtapBackend>),
    )
    .await;
    let (helper, watcher) = (connect(daemon).await, connect(daemon).await);
    call(&watcher, "WatchPrompts", &()).await.expect("watch");
    let mut started = signals(&watcher, "PromptStarted").await;
    let mut closed = signals(&watcher, "Closed").await;
    let mut helper_started = signals(&helper, "PromptStarted").await;
    let body = (uid, 7_u32, assertion(32));
    let pending = call(&helper, "CtapGetAssertion", &body);
    let follow = async {
        let signal = next_within(&mut started, 5000)
            .await
            .expect("PromptStarted reaches the key owner's watcher");
        let (id, context): (String, String) = signal.body().deserialize().expect("the body");
        assert_eq!(context, "passkey");
        // The helper, which watches nothing, is not told.
        assert!(next_within(&mut helper_started, 200).await.is_none());
        // The owner may follow it but not close it.
        call(&watcher, "Subscribe", &(id.as_str(),))
            .await
            .expect("the owner may read the passkey prompt");
        assert!(call(&watcher, "ClosePrompt", &(id.as_str(),))
            .await
            .is_err());
        call(&helper, "CtapCancel", &(uid, 7_u32))
            .await
            .expect("the helper's account may cancel");
        let signal = next_within(&mut closed, 5000)
            .await
            .expect("Closed reaches the subscriber when the request ends");
        let (gone,): (String,) = signal.body().deserialize().expect("the body");
        assert_eq!(gone, id);
        id
    };
    let (reply, id) = futures_lite::future::zip(pending, follow).await;
    let (answer, _): (u8, Fields) = reply
        .expect("the pending call answers")
        .body()
        .deserialize()
        .expect("the answer");
    assert_eq!(answer, ctap_status::KEEPALIVE_CANCEL);
    assert!(
        call(&watcher, "GetState", &(id.as_str(),)).await.is_err(),
        "the prompt is gone"
    );
}

#[test]
fn the_passkey_prompt_is_announced_only_to_the_key_owner() {
    // On the private bus every connection has the test's uid; that a watcher of another uid is
    // told nothing is tested in `api.rs` under the same name.
    let daemon = Daemon::start();
    run(passkey_prompt(&daemon));
}

#[test]
fn a_passkey_prompt_closes_when_its_request_ends() {
    let daemon = Daemon::start();
    run(passkey_prompt(&daemon));
}
