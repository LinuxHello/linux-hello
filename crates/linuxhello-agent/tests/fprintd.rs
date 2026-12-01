//! The fingerprint method against a fake `fprintd` on a real private bus: the calls it makes, in
//! which order, and how it maps what `fprintd` says. There is no fingerprint reader here; what a
//! real `fprintd` does is not tested.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{call, connect, is_error, my_uid, pid, run, Daemon};
use linuxhello_agent::bus::{serve_with_extras, Extras, Fingerprints};
use linuxhello_agent::methods::fingerprint::{FingerprintMethod, Fprintd};
use linuxhello_agent::methods::pin::{PinVerifier, VerifyError};
use linuxhello_agent::orchestrator::{Cancel, Method, MethodEnd};
use linuxhello_agent::state::Config;
use linuxhello_dbus::{EnrolStep, PromptReason, PromptResult};
use zbus::connection::Builder;
use zbus::fdo;
use zbus::object_server::SignalEmitter;
use zbus::{interface, OwnedObjectPath};

/// The calls the fake received, in order.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl Log {
    fn push(&self, line: impl Into<String>) {
        self.0.lock().unwrap().push(line.into());
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

/// The fake manager: it has a default reader, or none.
struct Manager {
    has_reader: bool,
}

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    async fn get_default_device(&self) -> fdo::Result<OwnedObjectPath> {
        if self.has_reader {
            Ok(OwnedObjectPath::try_from("/net/reactivated/Fprint/Device/0").unwrap())
        } else {
            Err(fdo::Error::Failed("no devices available".into()))
        }
    }
}

/// The errors of `fprintd` that the fake gives, under `fprintd`'s own error names.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
enum FprintError {
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The user has no finger enrolled.
    NoEnrolledPrints(String),
    /// The reader is claimed already.
    AlreadyInUse(String),
}

/// The fake reader: it answers a scan with a script of `VerifyStatus` results.
struct Device {
    log: Log,
    enrolled: Vec<String>,
    script: Vec<(String, bool)>,
    /// The calls the fake never answers, as a reader whose driver hangs.
    hang: Vec<&'static str>,
    /// Whether a verification was started and not yet stopped. Like the real `fprintd`, the fake
    /// counts a scan as in progress until `VerifyStop`, also after a result with `done`, and does
    /// not answer a `Release` before it.
    verifying: Arc<Mutex<bool>>,
    /// Whether the reader is claimed; a `Release` that is not answered leaves it claimed, as the
    /// real `fprintd` did in the hardware test.
    claimed: Arc<Mutex<bool>>,
}

impl Device {
    /// Waits for ever when `call` is one the fake does not answer.
    async fn maybe_hang(&self, call: &str) {
        if self.hang.contains(&call) {
            std::future::pending::<()>().await;
        }
    }
}

#[interface(name = "net.reactivated.Fprint.Device")]
impl Device {
    async fn list_enrolled_fingers(&self, username: String) -> Result<Vec<String>, FprintError> {
        self.log.push(format!("ListEnrolledFingers {username}"));
        self.maybe_hang("ListEnrolledFingers").await;
        if self.enrolled.is_empty() {
            Err(FprintError::NoEnrolledPrints("no prints".into()))
        } else {
            Ok(self.enrolled.clone())
        }
    }

    async fn delete_enrolled_finger(&mut self, finger: String) -> Result<(), FprintError> {
        self.log.push(format!("DeleteEnrolledFinger {finger}"));
        let before = self.enrolled.len();
        self.enrolled.retain(|f| *f != finger);
        if self.enrolled.len() == before {
            Err(FprintError::NoEnrolledPrints("no such print".into()))
        } else {
            Ok(())
        }
    }

    async fn claim(&self, username: String) -> Result<(), FprintError> {
        self.log.push(format!("Claim {username}"));
        self.maybe_hang("Claim").await;
        let mut claimed = self.claimed.lock().unwrap();
        if *claimed {
            return Err(FprintError::AlreadyInUse(
                "Device was already claimed".into(),
            ));
        }
        *claimed = true;
        Ok(())
    }

    async fn release(&self) -> fdo::Result<()> {
        self.log.push("Release");
        self.maybe_hang("Release").await;
        if *self.verifying.lock().unwrap() {
            std::future::pending::<()>().await;
        }
        *self.claimed.lock().unwrap() = false;
        Ok(())
    }

    async fn verify_start(
        &self,
        finger: String,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        self.log.push(format!("VerifyStart {finger}"));
        self.maybe_hang("VerifyStart").await;
        *self.verifying.lock().unwrap() = true;
        for (result, done) in &self.script {
            async_io::Timer::after(Duration::from_millis(20)).await;
            Self::verify_status(&emitter, result.clone(), *done)
                .await
                .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        }
        Ok(())
    }

    async fn verify_stop(&self) -> fdo::Result<()> {
        self.log.push("VerifyStop");
        self.maybe_hang("VerifyStop").await;
        *self.verifying.lock().unwrap() = false;
        Ok(())
    }

    async fn enroll_start(
        &self,
        finger: String,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> fdo::Result<()> {
        self.log.push(format!("EnrollStart {finger}"));
        for (result, done) in &self.script {
            async_io::Timer::after(Duration::from_millis(20)).await;
            Self::enroll_status(&emitter, result.clone(), *done)
                .await
                .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        }
        Ok(())
    }

    async fn enroll_stop(&self) -> fdo::Result<()> {
        self.log.push("EnrollStop");
        Ok(())
    }

    #[zbus(signal)]
    async fn enroll_status(
        emitter: &SignalEmitter<'_>,
        result: String,
        done: bool,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn verify_status(
        emitter: &SignalEmitter<'_>,
        result: String,
        done: bool,
    ) -> zbus::Result<()>;
}

/// How the fake `fprintd` is set up.
struct Setup {
    has_reader: bool,
    enrolled: Vec<&'static str>,
    script: Vec<(&'static str, bool)>,
    hang: Vec<&'static str>,
}

impl Setup {
    /// A reader with one enrolled finger that answers with `script`.
    fn with(script: Vec<(&'static str, bool)>) -> Self {
        Self {
            has_reader: true,
            enrolled: vec!["right-index-finger"],
            script,
            hang: Vec::new(),
        }
    }
}

/// Serves the fake `fprintd` on `daemon` and returns what it needs to stay alive and its log.
async fn fake_fprintd(daemon: &Daemon, setup: Setup) -> (zbus::Connection, Log) {
    let log = Log::default();
    let device = Device {
        log: log.clone(),
        enrolled: setup.enrolled.iter().map(|f| (*f).to_string()).collect(),
        script: setup
            .script
            .iter()
            .map(|(r, d)| ((*r).to_string(), *d))
            .collect(),
        hang: setup.hang,
        verifying: Arc::default(),
        claimed: Arc::default(),
    };
    let connection = Builder::address(daemon.address.as_str())
        .name("net.reactivated.Fprint")
        .serve_at(
            "/net/reactivated/Fprint/Manager",
            Manager {
                has_reader: setup.has_reader,
            },
        )
        .serve_at("/net/reactivated/Fprint/Device/0", device)
        .build()
        .await
        .expect("serve the fake fprintd");
    (connection, log)
}

/// Runs the fingerprint method for `anna` on a thread and returns how it ended.
fn run_method(daemon: &Daemon, cancel: &Cancel) -> MethodEnd {
    let mut method = FingerprintMethod::new("anna").on_bus(daemon.address.clone());
    let cancel = cancel.clone();
    std::thread::spawn(move || method.run(&cancel))
        .join()
        .unwrap()
}

#[test]
fn a_matching_finger_is_a_success() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) =
            fake_fprintd(&daemon, Setup::with(vec![("verify-match", true)])).await;
        assert_eq!(run_method(&daemon, &Cancel::default()), MethodEnd::Success);
        // The reader is claimed for the user who signs in, scanned, and given back.
        assert_eq!(
            log.lines(),
            [
                "ListEnrolledFingers anna",
                "Claim anna",
                "VerifyStart any",
                "VerifyStop",
                "Release"
            ]
        );
    });
}

#[test]
fn a_finger_that_does_not_match_is_not_recognised() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, _log) =
            fake_fprintd(&daemon, Setup::with(vec![("verify-no-match", true)])).await;
        assert_eq!(
            run_method(&daemon, &Cancel::default()),
            MethodEnd::Failure(PromptReason::NotRecognised)
        );
    });
}

#[test]
fn a_retry_result_keeps_the_scan_going() {
    let daemon = Daemon::start();
    run(async {
        let script = vec![
            ("verify-retry-scan", false),
            ("verify-finger-not-centered", false),
            ("verify-match", true),
        ];
        let (_fprintd, _log) = fake_fprintd(&daemon, Setup::with(script)).await;
        assert_eq!(run_method(&daemon, &Cancel::default()), MethodEnd::Success);
    });
}

#[test]
fn a_reader_that_goes_away_is_unavailable() {
    for result in [
        "verify-disconnected",
        "verify-unknown-error",
        "verify-something-new",
    ] {
        let daemon = Daemon::start();
        run(async {
            let (_fprintd, _log) = fake_fprintd(&daemon, Setup::with(vec![(result, true)])).await;
            assert_eq!(
                run_method(&daemon, &Cancel::default()),
                MethodEnd::Unavailable,
                "{result}"
            );
        });
    }
}

#[test]
fn cancelling_stops_the_scan_and_gives_the_reader_back() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(vec![])).await;
        let cancel = Cancel::default();
        let mut method = FingerprintMethod::new("anna").on_bus(daemon.address.clone());
        let flag = cancel.clone();
        let handle = std::thread::spawn(move || method.run(&flag));
        async_io::Timer::after(Duration::from_millis(400)).await;
        cancel.cancel();
        assert_eq!(handle.join().unwrap(), MethodEnd::Cancelled);
        let lines = log.lines();
        assert_eq!(
            &lines[lines.len() - 2..],
            ["VerifyStop", "Release"],
            "{lines:?}"
        );
    });
}

#[test]
fn a_user_with_no_enrolled_finger_is_unavailable() {
    let daemon = Daemon::start();
    run(async {
        let setup = Setup {
            enrolled: vec![],
            ..Setup::with(vec![("verify-match", true)])
        };
        let (_fprintd, log) = fake_fprintd(&daemon, setup).await;
        let method = FingerprintMethod::new("anna").on_bus(daemon.address.clone());
        assert!(!method.available());
        assert_eq!(
            run_method(&daemon, &Cancel::default()),
            MethodEnd::Unavailable
        );
        assert!(
            !log.lines().iter().any(|l| l.starts_with("Claim")),
            "nothing was claimed"
        );
    });
}

#[test]
fn no_reader_and_no_fprintd_are_unavailable() {
    let daemon = Daemon::start();
    run(async {
        // No fprintd on the bus at all.
        let method = FingerprintMethod::new("anna").on_bus(daemon.address.clone());
        assert!(!method.available());
        assert_eq!(
            run_method(&daemon, &Cancel::default()),
            MethodEnd::Unavailable
        );

        // fprintd without a reader.
        let setup = Setup {
            has_reader: false,
            ..Setup::with(vec![])
        };
        let (_fprintd, _log) = fake_fprintd(&daemon, setup).await;
        let _client = connect(&daemon).await;
        assert!(!method.available());
    });
}

#[test]
fn a_reader_with_a_finger_is_available() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, _log) = fake_fprintd(&daemon, Setup::with(vec![])).await;
        let method = FingerprintMethod::new("anna").on_bus(daemon.address.clone());
        assert!(method.available());
    });
}

#[test]
fn fingers_are_listed_in_the_closed_order_without_unknown_names() {
    let daemon = Daemon::start();
    run(async {
        let setup = Setup {
            enrolled: vec!["right-index-finger", "a-tentacle", "left-thumb"],
            ..Setup::with(vec![])
        };
        let (_fprintd, log) = fake_fprintd(&daemon, setup).await;
        let fprintd = Fprintd::on_bus(daemon.address.clone());
        assert_eq!(
            fprintd.list("anna").await,
            Ok(vec![
                "left-thumb".to_string(),
                "right-index-finger".to_string()
            ])
        );
        assert_eq!(log.lines(), ["ListEnrolledFingers anna"]);
    });
}

#[test]
fn no_enrolled_finger_is_an_empty_list() {
    let daemon = Daemon::start();
    run(async {
        let setup = Setup {
            enrolled: vec![],
            ..Setup::with(vec![])
        };
        let (_fprintd, _log) = fake_fprintd(&daemon, setup).await;
        let fprintd = Fprintd::on_bus(daemon.address.clone());
        assert_eq!(fprintd.list("anna").await, Ok(vec![]));
    });
}

#[test]
fn deleting_claims_for_the_user_deletes_and_releases() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(vec![])).await;
        let fprintd = Fprintd::on_bus(daemon.address.clone());
        assert_eq!(fprintd.delete("anna", "right-index-finger").await, Ok(()));
        // A finger that is not there is not an error, and the reader is still given back.
        assert_eq!(fprintd.delete("anna", "left-thumb").await, Ok(()));
        assert_eq!(
            log.lines(),
            [
                "Claim anna",
                "DeleteEnrolledFinger right-index-finger",
                "Release",
                "Claim anna",
                "DeleteEnrolledFinger left-thumb",
                "Release"
            ]
        );
    });
}

/// Serves the Agent with the finger calls on `daemon`, where uid `n` has the account `user<n>`.
async fn agent_with_fingerprints(daemon: &Daemon) -> zbus::Connection {
    serve_with_extras(
        Builder::address(daemon.address.as_str()),
        Config::new(vec![]),
        None,
        Extras {
            fingerprints: Some(Fingerprints {
                fprintd: Fprintd::on_bus(daemon.address.clone()),
                username_of: Arc::new(|uid| Some(format!("user{uid}"))),
                verifier: Arc::new(NoPin),
            }),
            ..Extras::default()
        },
    )
    .await
    .expect("serve the Agent")
}

#[test]
fn a_caller_lists_and_deletes_only_its_own_fingers() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(vec![])).await;
        let _agent = agent_with_fingerprints(&daemon).await;
        let client = connect(&daemon).await;
        let me = format!("user{}", my_uid());
        let reply = call(&client, "ListFingerprints", &())
            .await
            .expect("the list");
        let fingers: Vec<String> = reply.body().deserialize().unwrap();
        assert_eq!(fingers, ["right-index-finger"]);
        call(&client, "DeleteFingerprint", &("right-index-finger",))
            .await
            .expect("deleted");
        // There is no argument that names a user: fprintd is only ever asked for the caller.
        assert_eq!(
            log.lines(),
            [
                format!("ListEnrolledFingers {me}"),
                format!("Claim {me}"),
                "DeleteEnrolledFinger right-index-finger".to_string(),
                "Release".to_string()
            ]
        );
    });
}

/// R-20, #362: a finger call that waits on a slow `fprintd` holds up nobody else's call. Another
/// connection opens a prompt, which changes the Agent's state, while `ListFingerprints` waits.
#[test]
fn a_slow_fprintd_does_not_hold_up_other_calls() {
    let daemon = Daemon::start();
    run(async {
        let mut setup = Setup::with(vec![]);
        setup.hang = vec!["ListEnrolledFingers"];
        let (_fprintd, _log) = fake_fprintd(&daemon, setup).await;
        let _agent = agent_with_fingerprints(&daemon).await;
        let (lister, opener) = (connect(&daemon).await, connect(&daemon).await);
        let list = call(&lister, "ListFingerprints", &());
        let other = async {
            // Let the list call reach the fake and wait there.
            async_io::Timer::after(Duration::from_millis(300)).await;
            let started = std::time::Instant::now();
            call(
                &opener,
                "OpenPrompt",
                &(pid("p1").as_str(), i64::from(my_uid())),
            )
            .await
            .expect("open the prompt");
            started.elapsed()
        };
        let (listed, took) = futures_lite::future::zip(list, other).await;
        assert!(
            took < Duration::from_secs(1),
            "OpenPrompt waited {took:?} for the finger call"
        );
        // The finger call itself ends at its own limit, as unavailable.
        assert!(
            is_error(&listed, "io.github.LinuxHello.Error.Unavailable"),
            "{listed:?}"
        );
    });
}

#[test]
fn an_unknown_finger_name_is_invalid() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(vec![])).await;
        let _agent = agent_with_fingerprints(&daemon).await;
        let client = connect(&daemon).await;
        for finger in ["any", "", "right-index-finger ", "../anna"] {
            let result = call(&client, "DeleteFingerprint", &(finger,)).await;
            assert!(
                is_error(&result, "io.github.LinuxHello.Error.InvalidArgument"),
                "{finger:?}: {result:?}"
            );
        }
        assert!(log.lines().is_empty(), "fprintd was not asked");
    });
}

#[test]
fn the_finger_calls_without_fprintd_are_unavailable() {
    let daemon = Daemon::start();
    run(async {
        let _agent = agent_with_fingerprints(&daemon).await;
        let client = connect(&daemon).await;
        let listed = call(&client, "ListFingerprints", &()).await;
        assert!(
            is_error(&listed, "io.github.LinuxHello.Error.Unavailable"),
            "{listed:?}"
        );
        let deleted = call(&client, "DeleteFingerprint", &("left-thumb",)).await;
        assert!(
            is_error(&deleted, "io.github.LinuxHello.Error.Unavailable"),
            "{deleted:?}"
        );
    });
}

/// A verifier for which no PIN is right.
struct NoPin;

impl PinVerifier for NoPin {
    fn available(&self, _uid: u32) -> bool {
        false
    }
    fn verify(&self, _uid: u32, _pin: &[u8]) -> Result<bool, VerifyError> {
        Err(VerifyError)
    }
}

/// Enrols `right-index-finger` of `anna` against a fake that answers with `script`, and returns
/// the outcome, the steps and the fake's log.
fn enrol_with(
    script: Vec<(&'static str, bool)>,
) -> (
    PromptResult,
    PromptReason,
    Vec<(EnrolStep, u32)>,
    Vec<String>,
) {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(script)).await;
        let fprintd = Fprintd::on_bus(daemon.address.clone());
        let mut steps = Vec::new();
        let outcome = fprintd
            .enrol(
                "anna",
                "right-index-finger",
                &Cancel::default(),
                &mut |step, done| {
                    steps.push((step, done));
                },
            )
            .await;
        (outcome.result, outcome.reason, steps, log.lines())
    })
}

#[test]
fn enrolment_reports_each_touch() {
    let (result, _, steps, log) = enrol_with(vec![
        ("enroll-stage-passed", false),
        ("enroll-retry-scan", false),
        ("enroll-finger-not-centered", false),
        ("enroll-swipe-too-short", false),
        ("enroll-remove-and-retry", false),
        ("enroll-stage-passed", false),
        ("enroll-completed", true),
    ]);
    assert_eq!(result, PromptResult::Success);
    assert_eq!(
        steps,
        [
            (EnrolStep::Waiting, 0),
            (EnrolStep::Passed, 1),
            (EnrolStep::Waiting, 1),
            (EnrolStep::Retry, 1),
            (EnrolStep::NotCentred, 1),
            (EnrolStep::TooShort, 1),
            (EnrolStep::Lift, 1),
            (EnrolStep::Passed, 2),
            (EnrolStep::Waiting, 2),
        ]
    );
    // Claimed for the user, enrolled, and always stopped and given back.
    assert_eq!(
        log,
        [
            "Claim anna",
            "EnrollStart right-index-finger",
            "EnrollStop",
            "Release"
        ]
    );
}

#[test]
fn an_enrolment_that_fails_says_why() {
    for (status, reason) in [
        ("enroll-duplicate", PromptReason::Duplicate),
        ("enroll-data-full", PromptReason::StorageFull),
        ("enroll-disconnected", PromptReason::DeviceGone),
        ("enroll-failed", PromptReason::None),
        ("enroll-unknown-error", PromptReason::None),
    ] {
        let (result, why, _, log) = enrol_with(vec![(status, true)]);
        assert_eq!((result, why), (PromptResult::Failure, reason), "{status}");
        assert_eq!(&log[log.len() - 2..], ["EnrollStop", "Release"], "{status}");
    }
}

#[test]
fn enrolment_without_a_pin_set_is_refused_before_fprintd_is_asked() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(vec![])).await;
        let _agent = agent_with_fingerprints(&daemon).await;
        let client = connect(&daemon).await;
        // No prompt, and no PIN service: refused, and fprintd is never asked.
        let result = call(&client, "EnrolFingerprint", &("p", "right-index-finger")).await;
        assert!(result.is_err(), "{result:?}");
        let unknown = call(&client, "EnrolFingerprint", &("p", "any")).await;
        assert!(
            is_error(&unknown, "io.github.LinuxHello.Error.InvalidArgument"),
            "{unknown:?}"
        );
        assert!(
            log.lines().is_empty(),
            "fprintd was not asked: {:?}",
            log.lines()
        );
    });
}

/// Cancels a scan of a fake whose `hang` calls never answer, and returns how long the method took
/// to end after the cancel and the calls the fake saw.
fn cancel_with_hanging(hang: Vec<&'static str>) -> (Duration, MethodEnd, Vec<String>) {
    let daemon = Daemon::start();
    run(async {
        let setup = Setup {
            hang,
            ..Setup::with(vec![])
        };
        let (_fprintd, log) = fake_fprintd(&daemon, setup).await;
        let cancel = Cancel::default();
        let mut method = FingerprintMethod::new("anna").on_bus(daemon.address.clone());
        let flag = cancel.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(method.run(&flag));
        });
        async_io::Timer::after(Duration::from_millis(400)).await;
        cancel.cancel();
        let cancelled = std::time::Instant::now();
        let end = receiver
            .recv_timeout(Duration::from_secs(30))
            .expect("the method ended within 30 s of the cancel");
        (cancelled.elapsed(), end, log.lines())
    })
}

#[test]
fn a_cancelled_scan_ends_when_fprintd_does_not_answer_verify_stop() {
    let (took, end, lines) = cancel_with_hanging(vec!["VerifyStop"]);
    assert_eq!(end, MethodEnd::Cancelled, "{lines:?}");
    assert!(took < Duration::from_secs(12), "took {took:?}");
    assert!(lines.contains(&"Release".to_string()), "{lines:?}");
}

#[test]
fn a_cancelled_scan_ends_when_fprintd_does_not_answer_verify_start() {
    let (took, end, lines) = cancel_with_hanging(vec!["VerifyStart"]);
    assert_ne!(end, MethodEnd::Success, "{lines:?}");
    assert!(took < Duration::from_secs(12), "took {took:?}");
}

#[test]
fn a_cancelled_scan_ends_when_fprintd_answers_nothing_after_the_claim() {
    let (took, _end, lines) = cancel_with_hanging(vec!["VerifyStart", "VerifyStop", "Release"]);
    assert!(took < Duration::from_secs(17), "took {took:?} {lines:?}");
}

#[test]
fn a_finished_scan_is_stopped_before_the_reader_is_given_back() {
    for result in ["verify-match", "verify-no-match", "verify-disconnected"] {
        let daemon = Daemon::start();
        run(async {
            let (_fprintd, log) = fake_fprintd(&daemon, Setup::with(vec![(result, true)])).await;
            let started = std::time::Instant::now();
            run_method(&daemon, &Cancel::default());
            // A Release that fprintd does not answer would take the five seconds of the call limit.
            assert!(
                started.elapsed() < Duration::from_secs(4),
                "{result}: {:?}",
                started.elapsed()
            );
            let lines = log.lines();
            assert_eq!(
                &lines[lines.len() - 2..],
                ["VerifyStop", "Release"],
                "{result}: {lines:?}"
            );
        });
    }
}

#[test]
fn the_reader_can_be_claimed_again_after_a_scan_that_did_not_match() {
    let daemon = Daemon::start();
    run(async {
        let (_fprintd, log) =
            fake_fprintd(&daemon, Setup::with(vec![("verify-no-match", true)])).await;
        for _ in 0..2 {
            assert_eq!(
                run_method(&daemon, &Cancel::default()),
                MethodEnd::Failure(PromptReason::NotRecognised)
            );
        }
        let claims = log.lines().iter().filter(|l| *l == "Claim anna").count();
        assert_eq!(claims, 2, "{:?}", log.lines());
    });
}
