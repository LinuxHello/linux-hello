//! The Agent's D-Bus glue: serves the state API of ADR-0014 on a bus connection.
//!
//! This is the thin layer between the bus and [`Api`]. It asks the bus for the sender's
//! credentials (`GetConnectionCredentials`), once per connection ([`credentials`]), and passes the
//! uid it got, or none, to the request layer; it never takes a uid from a message. A subscriber is the calling connection
//! itself, named by its unique bus name from the message header, so nobody can subscribe
//! someone else. Every member takes the interface as shared; the state is behind a lock of the
//! Agent's own that no member holds while it waits (on the bus, fprintd or logind), so one slow
//! call holds up no other (R-20, #362). Notifications are sent as unicast signals to exactly the peers the request layer
//! names; the Agent emits no broadcast signal.
//!
//! The members are the Rust method names in PascalCase: `OpenPrompt`, `ReportState`, `GetState`,
//! `Subscribe`, `ClosePrompt`, `GetCapabilities`, `GetEffectivePolicy`, `GetPinRules`, `GetStatus`, `GetStatusDetails`, `GetPromptStatus`, `ExpectPin`, and the signals `MethodsAvailable`, `ActiveMethods`, `State` and
//! `Result` of `linuxhello_dbus::SIGNALS`. A refusal is a D-Bus error of the closed set
//! `linuxhello_dbus::ERRORS` under `io.github.LinuxHello.Error` ([`AgentError`]): `Denied`,
//! `LimitReached`, `InvalidArgument`, `InvalidPolicy`, `Unavailable` or `Damaged`.
//!
//! Security properties: `signals_reach_only_the_subscribed_peer` (P-05, over a real bus) and
//! `caller_without_peer_credentials_is_refused` (P-02, in the request layer).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use futures_lite::StreamExt;
use linuxhello_dbus::{
    ctap_status, AuthMethod, PromptId, PromptReason, PromptResult, AGENT_BUS_NAME, AGENT_INTERFACE,
    AGENT_OBJECT_PATH, CAPABILITIES, INTERFACE_VERSION, SIGNAL_CTAP_STATUS,
};
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use zbus::fdo;
use zbus::message::Header;
use zbus::names::{BusName, UniqueName};
use zbus::{connection, interface, Connection};

use crate::api::{Api, ApiError, Caller, KeyAnswer, Notification, PeerName};
use crate::audit::{Action, Audit, Event};
use crate::credindex::CredentialIndex;
use crate::methods::face::FaceHelper;
use crate::methods::fingerprint::{Fprintd, FINGERS};
use crate::methods::pin::enrol::{
    run_change, run_check, run_set, run_set_passkey_file, CheckJob, Job, PasskeyFiles, PinEnrolment,
};
use crate::methods::pin::{KeyProbe, PinInbox, PinVerifier};
use crate::orchestrator::{Method, Orchestrator, Reporter};
use crate::passkey::window::{pin_target, Desk, Waiting};
use crate::passkey::NoGesture;
use crate::pinlock::service::{wall_clock_seconds, PinLockService};
use crate::pinsocket::{PinSocket, PinTarget, Process};
use crate::policy::schema::parse_layer;
use crate::policy::user_store::{UserPolicyStore, MAX_POLICY_BYTES};
use crate::promptpeer::PromptPeer;
use crate::state::{Config, Outcome, Update};
use crate::vkey::KeyHolders;
use ctap::{admit, check_params, Command, CtapBackend, Fields, NoProvider, Pending};

pub mod credentials;
pub mod ctap;
pub mod logind;
pub mod polkit;
pub mod systemd;

use credentials::{CallerCache, Credentials};
use logind::{needs_local_seat, Locality, SessionProbe};
use polkit::{Answer, Polkit, RESET_ACTION};

/// How long an authentication may take before it fails with `timeout`.
const AUTH_DEADLINE: Duration = Duration::from_secs(60);

/// Makes the methods an authentication runs: for the user being authenticated, the prompt the PIN
/// is announced for, and the prompt's context (`login`, `unlock`, `sudo` or `session`), which says
/// whether a right PIN opens the user's unlock window (ADR-0029). The default makes no method, and
/// every authentication then fails at once with no methods offered.
pub type MethodFactory = Arc<dyn Fn(u32, &PinTarget, &str) -> Vec<Box<dyn Method>> + Send + Sync>;

/// A report of the orchestrator for the prompt that `uid` opened, on its way to the state store.
pub struct AgentUpdate {
    /// The user who opened the prompt, which keys it in the store.
    uid: u32,
    /// The prompt.
    prompt: PromptId,
    /// The job that reports: the report is dropped unless it is the prompt's current job (R-21).
    generation: u64,
    /// What happened.
    update: Update,
}

/// The reporter of an authentication: sends every update to the bus thread, which applies it.
struct ChannelReporter {
    /// Where the updates go.
    updates: Sender<AgentUpdate>,
    /// The user who opened the prompt.
    uid: u32,
    /// The prompt.
    prompt: PromptId,
    /// The job that reports.
    generation: u64,
}

impl Reporter for ChannelReporter {
    fn report(&mut self, update: Update) {
        let _ = self.updates.send(AgentUpdate {
            uid: self.uid,
            prompt: self.prompt.clone(),
            generation: self.generation,
            update,
        });
    }
}

/// The Agent's state API as a D-Bus object.
pub struct AgentService {
    /// The request layer that decides every call. Shared with the job of `SetUserPolicy`, which
    /// stores the layer only after the PIN was checked on a thread of its own.
    api: Arc<Mutex<Api>>,
    /// When the service was made: the origin of the time the store's prompts are aged by.
    started: Instant,
    /// The PIN socket that `ExpectPin` announces a PIN to, when the Agent has one.
    pin_socket: Option<Arc<PinSocket>>,
    /// Where the PIN socket hands PINs to `SetPin` and `ChangePin`, and what they call.
    pin_change: Option<PinChange>,
    /// The PIN lock, which `ChangePin` counts a wrong current PIN in.
    lock: Option<Arc<PinLockService>>,
    /// What checks the caller's PIN before `SetUserPolicy` stores a layer; without it
    /// `SetUserPolicy` is `Unavailable`.
    pin_verifier: Option<Arc<dyn PinVerifier>>,
    /// What makes and opens a person's passkey file; without it `SetPasskeyFile` is `Unavailable`.
    passkey_files: Option<Arc<dyn PasskeyFiles>>,
    /// Makes the methods that an authentication runs, for the user being authenticated.
    methods: MethodFactory,
    /// How long an authentication may take before it fails with `timeout`.
    auth_deadline: Duration,
    /// Where the orchestrator's reports go, to be applied to the state store on the bus thread;
    /// `None` until the service is served.
    updates: Option<Sender<AgentUpdate>>,
    /// What `ListFingerprints` and `DeleteFingerprint` use; without it they are `Unavailable`.
    fingerprints: Option<Fingerprints>,
    /// What the face calls use; without it they are `Unavailable`.
    faces: Option<Faces>,
    /// What `Reset` asks before it resets a user's own enrolment; without it `Reset` is
    /// `Unavailable` for anyone but root.
    polkit: Option<Polkit>,
    /// The users' lists of passkeys, which `Reset` deletes from; `None` when the Agent keeps none.
    credential_index: Option<Arc<CredentialIndex>>,
    /// What says where the caller of a `sudo` or `session` prompt is, before a sensor starts
    /// (ADR-0023, amendment of 2026-11-23). Without it nothing is asked and nothing is refused:
    /// that is for a service that is embedded in a test; the Agent's own `main` always sets it.
    session_probe: Option<Arc<dyn SessionProbe>>,
    /// The callers' credentials, asked of the bus once per connection and dropped when it leaves
    /// (`credentials_are_looked_up_once_per_connection`, R-20, #362).
    callers: CallerCache,
    /// The uid of the account `linuxhello-ctap`, the only caller of the `Ctap*` members
    /// (ADR-0033, decision 2); without it every `Ctap*` call is `Denied`.
    ctap_account: Option<u32>,
    /// Which users' keys the Agent holds now (ADR-0033, decision 3); without it every `Ctap*`
    /// request is `Denied`.
    key_holders: Option<Arc<dyn KeyHolders>>,
    /// What answers an admitted CTAP2 request.
    ctap_backend: Arc<dyn CtapBackend>,
    /// The CTAP2 requests in flight, one per key.
    ctap_pending: Pending,
    /// What the prompt window's calls use; without it every such call is `Denied`.
    prompt_window: Option<PromptWindow>,
}

/// What a [`WindowCheck`] answers, once the bus and systemd have.
pub type Checked = Pin<Box<dyn Future<Output = PromptPeer> + Send>>;

/// Asks what a live caller is, given the users whose request waits; production asks systemd
/// ([`systemd::window_check`]).
pub type WindowCheck =
    Arc<dyn Fn(Connection, UniqueName<'static>, BTreeSet<u32>) -> Checked + Send + Sync>;

/// What the calls of the prompt window need (ADR-0034, point 3; #639).
#[derive(Clone)]
pub struct PromptWindow {
    /// The requests that wait for a window, shared with the presence check that puts them there.
    pub desk: Arc<Desk>,
    /// What tells the Agent's own window from any other caller, asked at every call.
    pub check: WindowCheck,
}

/// The management of enrolled fingers for the settings page (ADR-0027, point 2).
#[derive(Clone)]
pub struct Fingerprints {
    /// The fingerprint service.
    pub fprintd: Fprintd,
    /// The account name of a uid, for which `fprintd` claims the reader; `None` for a uid
    /// without one.
    pub username_of: Arc<dyn Fn(u32) -> Option<String> + Send + Sync>,
    /// What checks the person's PIN before `EnrolFingerprint` adds a finger.
    pub verifier: Arc<dyn PinVerifier>,
}

/// The management of the face for the settings page (ADR-0027, point 3; #315).
#[derive(Clone)]
pub struct Faces {
    /// The face helper, which runs Howdy.
    pub helper: FaceHelper,
    /// The account name of a uid, which the helper is asked about; `None` for a uid without one.
    pub username_of: Arc<dyn Fn(u32) -> Option<String> + Send + Sync>,
    /// What checks the person's PIN before `EnrolFace` records a face.
    pub verifier: Arc<dyn PinVerifier>,
    /// Whether the policy of a uid lets only an infrared camera count
    /// (`methods.face_requires_ir`, #141).
    pub infrared_required: Arc<dyn Fn(u32) -> bool + Send + Sync>,
}

impl AgentService {
    /// A service over an empty state store with the given settings.
    pub fn new(config: Config) -> Self {
        Self {
            api: Arc::new(Mutex::new(Api::new(config))),
            started: Instant::now(),
            pin_socket: None,
            pin_change: None,
            lock: None,
            pin_verifier: None,
            passkey_files: None,
            methods: Arc::new(|_, _, _| Vec::new()),
            auth_deadline: AUTH_DEADLINE,
            updates: None,
            fingerprints: None,
            faces: None,
            polkit: None,
            credential_index: None,
            session_probe: None,
            callers: CallerCache::new(),
            ctap_account: None,
            key_holders: None,
            ctap_backend: Arc::new(NoProvider),
            ctap_pending: Pending::default(),
            prompt_window: None,
        }
    }

    /// Refuses a `Ctap*` call unless the caller is the helper's account and the Agent holds the
    /// key of `uid` (ADR-0033, decisions 2 and 3).
    fn admit_ctap(&self, caller: &Caller, uid: u32) -> Result<(), AgentError> {
        admit(
            caller.uid,
            self.ctap_account,
            uid,
            self.key_holders.as_deref(),
        )
        .map_err(to_bus)
    }

    /// The waiting request of the caller, when the caller is the prompt window the Agent started
    /// for it. Everyone else gets the one refusal `Denied`, whether a request waits or not
    /// (`only_the_agents_own_window_reads_the_waiting_request`).
    async fn window_request(
        &self,
        header: &Header<'_>,
        connection: &Connection,
    ) -> (Caller, Result<(Arc<Desk>, u32, Waiting), ApiError>) {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (Some(uid), Some(sender), Some(window)) =
            (caller.uid, header.sender(), self.prompt_window.clone())
        else {
            return (caller, Err(ApiError::Denied));
        };
        let sender = sender.to_owned();
        let peer = (window.check)(connection.clone(), sender, window.desk.waiting_uids()).await;
        let found = match peer {
            PromptPeer::Refused => None,
            // None of the calls is presence, so a window that is not pinned may make them all: the
            // TPM checks the PIN it sends.
            PromptPeer::Unpinned | PromptPeer::Pinned => window.desk.waiting(uid),
        };
        let found = found.map(|waiting| (window.desk, uid, waiting));
        (caller, found.ok_or(ApiError::Denied))
    }

    /// Serves one CTAP2 request that waits for the user: admits it, checks its fields, and runs it
    /// off the bus thread until it is answered, cancelled or out of time (ADR-0033, decisions 2 to
    /// 6). `CtapStatus` goes to the caller alone when the back end says the request waits.
    async fn ctap_request(
        &self,
        command: Command,
        uid: u32,
        request: u32,
        params: Fields,
        sender: Option<UniqueName<'static>>,
        connection: &Connection,
    ) -> Result<ctap::Answer, AgentError> {
        let caller = caller_of(connection, sender.as_ref(), &self.callers).await;
        self.admit_ctap(&caller, uid)?;
        check_params(command, &params).map_err(to_bus)?;
        let backend = Arc::clone(&self.ctap_backend);
        let pending = self.ctap_pending.clone();
        let api = Arc::clone(&self.api);
        // The prompt of this request once it waits for the user, and whether it could not be
        // opened (#568).
        let opened: Arc<Mutex<(Option<PromptId>, bool)>> = Arc::new(Mutex::new((None, false)));
        let slot = Arc::clone(&opened);
        let bus = connection.clone();
        let peer = sender.map(|name| name.to_string());
        let answer = off_thread_counted(&CTAP_REQUESTS, move || {
            pending.run(uid, request, move |cancel| {
                let waiting = || {
                    let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
                    if slot.0.is_none() && !slot.1 {
                        // The prompt shows in the key owner's session and nowhere else
                        // (ADR-0025, decision 6); `uid` is the owner `admit` accepted.
                        let opening = api
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .open_agent_prompt(uid, request);
                        match opening {
                            Ok((prompt, notes)) => {
                                slot.0 = Some(prompt);
                                for note in &notes {
                                    futures_lite::future::block_on(send(&bus, note));
                                }
                            }
                            Err(_) => {
                                // Fail closed: no request waits for the user without a prompt.
                                slot.1 = true;
                                cancel.fire();
                                return;
                            }
                        }
                    }
                    drop(slot);
                    let _ = futures_lite::future::block_on(bus.emit_signal(
                        peer.as_deref(),
                        AGENT_OBJECT_PATH,
                        AGENT_INTERFACE,
                        SIGNAL_CTAP_STATUS,
                        &(request, ctap_status::WAITS_FOR_USER),
                    ));
                };
                backend.answer(command, uid, &params, cancel, &waiting)
            })
        })
        .await;
        let (prompt, failed) =
            std::mem::take(&mut *opened.lock().unwrap_or_else(PoisonError::into_inner));
        if let Some(prompt) = prompt {
            self.api().close_agent_prompt(uid, &prompt);
            self.flush(connection).await;
        }
        if failed {
            return Err(to_bus(ApiError::Unavailable));
        }
        answer
            .ok_or_else(|| to_bus(ApiError::Unavailable))?
            .map_err(to_bus)
    }

    /// The fingerprint management and the account name of `caller`, for the finger calls.
    fn fingerprints_of(&self, caller: &Caller) -> Result<(Fingerprints, String), AgentError> {
        let uid = caller.uid.ok_or_else(|| to_bus(ApiError::Denied))?;
        let fingerprints = self
            .fingerprints
            .clone()
            .ok_or_else(|| to_bus(ApiError::Unavailable))?;
        let username =
            (fingerprints.username_of)(uid).ok_or_else(|| to_bus(ApiError::Unavailable))?;
        Ok((fingerprints, username))
    }

    /// The face management and the account name of `caller`, for the face calls.
    fn faces_of(&self, caller: &Caller) -> Result<(Faces, String), AgentError> {
        let uid = caller.uid.ok_or_else(|| to_bus(ApiError::Denied))?;
        let faces = self
            .faces
            .clone()
            .ok_or_else(|| to_bus(ApiError::Unavailable))?;
        let username = (faces.username_of)(uid).ok_or_else(|| to_bus(ApiError::Unavailable))?;
        Ok((faces, username))
    }

    /// The request layer and its state. The Agent's own lock, not the bus interface's: it is held
    /// only while the state is read or changed, never while the Agent waits on the bus, a sensor or
    /// fprintd, so a slow call holds up no other call (`a_slow_fprintd_does_not_hold_up_other_calls`,
    /// R-20, #362). A panic while it was held is a panic in the request layer, which changes the
    /// state only by whole steps; the state is used as it is.
    fn api(&self) -> MutexGuard<'_, Api> {
        self.api.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the PIN key of `uid` still loads, asked of the key probe on a thread of its own and
    /// never under the state lock, so that a slow TPM provider holds up no other call
    /// (`a_slow_key_probe_does_not_hold_up_other_calls`, R-20, #362). `None`, "nobody can tell",
    /// without a uid or a probe, or when [`MAX_PROBES`] are already being asked.
    async fn key_answer(&self, uid: Option<u32>) -> KeyAnswer {
        let (Some(uid), Some(probe)) = (uid, self.api().key_probe()) else {
            return KeyAnswer::Known(None);
        };
        KeyAnswer::Known(off_thread(move || probe.key_loads(uid)).await.flatten())
    }

    /// Sends the `Closed` signal for every prompt that closed since the last call, to the peers
    /// that were subscribed to it and to nobody else.
    async fn flush(&self, connection: &Connection) {
        let notes = self.api().take_closures();
        for note in &notes {
            send(connection, note).await;
        }
    }

    /// Moves the Agent's clock forward and closes the prompts that have had no report for too
    /// long, before a call changes state, and tells their subscribers at once: a prompt closed
    /// here is never left unannounced until some later call flushes
    /// (`a_stale_prompt_closed_by_any_state_changing_call_is_announced_at_once`, R-20, #362).
    async fn tick(&self, connection: &Connection) {
        self.api().advance(self.started.elapsed());
        self.flush(connection).await;
    }

    /// A service with a user policy store.
    pub fn with_user_policy_store(config: Config, user_policies: Option<UserPolicyStore>) -> Self {
        Self::with_audit(config, user_policies, Audit::none())
    }

    /// A service with a user policy store that records its refusals and policy changes in
    /// `audit`.
    pub fn with_audit(
        config: Config,
        user_policies: Option<UserPolicyStore>,
        audit: Audit,
    ) -> Self {
        Self {
            api: Arc::new(Mutex::new(
                Api::new(config)
                    .with_user_policy_store(user_policies)
                    .with_audit(audit),
            )),
            started: Instant::now(),
            pin_socket: None,
            pin_change: None,
            lock: None,
            pin_verifier: None,
            passkey_files: None,
            methods: Arc::new(|_, _, _| Vec::new()),
            auth_deadline: AUTH_DEADLINE,
            updates: None,
            fingerprints: None,
            faces: None,
            polkit: None,
            credential_index: None,
            session_probe: None,
            callers: CallerCache::new(),
            ctap_account: None,
            key_holders: None,
            ctap_backend: Arc::new(NoProvider),
            ctap_pending: Pending::default(),
            prompt_window: None,
        }
    }

    /// The same service with the PIN lock that `GetStatus` reads.
    #[must_use]
    pub fn with_pin_lock(self, pin_lock: Option<Arc<PinLockService>>) -> Self {
        Self {
            lock: pin_lock.clone(),
            api: rebuilt(self.api, |api| api.with_shared_pin_lock(pin_lock)),
            ..self
        }
    }

    /// Starts `work` on a thread of its own, or ends the job of `prompt` as a failure and says
    /// "unavailable" when the system refuses a thread: the job's entry in the state is removed, so
    /// the prompt does not stay "running" and the Agent does not panic (R-05, #348;
    /// refusing a thread is not provoked by a test).
    fn spawn_job(
        &self,
        prompt: &PromptId,
        opener: u32,
        work: impl FnOnce() + Send + 'static,
    ) -> Result<(), AgentError> {
        match std::thread::Builder::new()
            .name("linuxhello-job".into())
            .spawn(work)
        {
            Ok(_) => Ok(()),
            Err(_) => Err(self.end_unwaited(prompt, opener)),
        }
    }

    /// Ends a job that could not be given a wait for its prompt, because that prompt already has
    /// one: the prompt must not stay "running" (the way `Authenticate` ends without an updates
    /// channel), and the caller is told the service cannot do it now.
    fn end_unwaited(&self, prompt: &PromptId, opener: u32) -> AgentError {
        self.api().agent_report(
            opener,
            prompt,
            Update::Result(Outcome::new(PromptResult::Failure)),
        );
        to_bus(ApiError::Unavailable)
    }

    /// Starts the job of `SetPin` or `ChangePin` on a thread of its own.
    async fn start_pin_job(
        &self,
        prompt_id: &str,
        change: bool,
        header: &Header<'_>,
        connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (Some(pin_change), Some(lock), Some(updates)) = (
            self.pin_change.clone(),
            self.lock.clone(),
            self.updates.clone(),
        ) else {
            return Err(to_bus(ApiError::Unavailable));
        };
        let has_pin = caller
            .uid
            .is_some_and(|uid| pin_change.enrolment.has_pin(uid));
        let start = self
            .api()
            .begin_pin_change(caller, prompt_id, change, has_pin)
            .map_err(to_bus)?;
        // Registered before the call returns, so that a PIN sent right after it is not lost. It
        // waits for the PINs announced for this prompt and for no other (P-46).
        let Some(wait) = pin_change.inbox.wait_for_prompt(PinTarget {
            opener: start.opener_uid,
            prompt: start.prompt.clone(),
        }) else {
            return Err(self.end_unwaited(&start.prompt, start.opener_uid));
        };
        let (prompt, opener) = (start.prompt.clone(), start.opener_uid);
        self.spawn_job(&prompt, opener, move || {
            let job = Job {
                subject: start.subject,
                rules: &start.rules,
                wait: PIN_WAIT,
                lock: &lock,
                enrolment: &*pin_change.enrolment,
                clock: wall_clock_seconds,
            };
            let ran = catch_unwind(AssertUnwindSafe(|| {
                if change {
                    run_change(&job, &wait, &start.stop)
                } else {
                    run_set(&job, &wait, &start.stop)
                }
            }));
            // Whatever went wrong, the prompt must not stay "running" for ever.
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        })
    }

    /// The same service with the PIN socket that `ExpectPin` announces to.
    #[must_use]
    pub fn with_pin_socket(self, pin_socket: Option<Arc<PinSocket>>) -> Self {
        Self { pin_socket, ..self }
    }
}

/// Serves the Agent's state API on the connection that `builder` makes: claims the bus name of
/// ADR-0012 and exports the object at its path. Production uses the system bus
/// (`connection::Builder::system()`); tests use the address of a private bus.
///
/// # Errors
///
/// Any error of the bus connection, of claiming the name, or of exporting the object.
pub async fn serve(builder: connection::Builder<'_>, config: Config) -> zbus::Result<Connection> {
    serve_with(builder, config, None).await
}

/// Serves the Agent's state API with an optional user policy store.
pub async fn serve_with(
    builder: connection::Builder<'_>,
    config: Config,
    user_policies: Option<UserPolicyStore>,
) -> zbus::Result<Connection> {
    serve_with_audit(builder, config, user_policies, Audit::none()).await
}

/// Serves the Agent's state API with an optional user policy store and an audit trail.
pub async fn serve_with_audit(
    builder: connection::Builder<'_>,
    config: Config,
    user_policies: Option<UserPolicyStore>,
    audit: Audit,
) -> zbus::Result<Connection> {
    serve_with_pin_socket(builder, config, user_policies, audit, None).await
}

/// Serves the Agent's state API with an optional user policy store, an audit trail and the PIN
/// socket that `ExpectPin` announces to. Without a socket `ExpectPin` is `Unavailable`.
pub async fn serve_with_pin_socket(
    builder: connection::Builder<'_>,
    config: Config,
    user_policies: Option<UserPolicyStore>,
    audit: Audit,
    pin_socket: Option<Arc<PinSocket>>,
) -> zbus::Result<Connection> {
    serve_with_pin_lock(builder, config, user_policies, audit, pin_socket, None).await
}

/// Serves the Agent's state API with everything the Agent has: a user policy store, an audit
/// trail, the PIN socket and the PIN lock that `GetStatus` reads.
pub async fn serve_with_pin_lock(
    builder: connection::Builder<'_>,
    config: Config,
    user_policies: Option<UserPolicyStore>,
    audit: Audit,
    pin_socket: Option<Arc<PinSocket>>,
    pin_lock: Option<PinLockService>,
) -> zbus::Result<Connection> {
    let extras = Extras {
        audit: Some(audit),
        pin_socket,
        pin_lock: pin_lock.map(Arc::new),
        ..Extras::default()
    };
    serve_with_extras(builder, config, user_policies, extras).await
}

/// What `SetPin` and `ChangePin` need: the inbox the PIN socket fills, and what makes the keys.
#[derive(Clone)]
pub struct PinChange {
    /// Where the PIN socket hands PINs.
    pub inbox: Arc<PinInbox>,
    /// What sets and changes a PIN.
    pub enrolment: Arc<dyn PinEnrolment>,
}

/// How long `SetPin` and `ChangePin` wait for each PIN after the call: the socket's own window and
/// a margin for the client to send it.
const PIN_WAIT: Duration = Duration::from_secs(60);

/// What the Agent has besides its configuration and its policy store.
#[derive(Default)]
pub struct Extras {
    /// The audit trail of refusals and policy changes.
    pub audit: Option<Audit>,
    /// The PIN socket that `ExpectPin` announces a PIN to.
    pub pin_socket: Option<Arc<PinSocket>>,
    /// The PIN lock that `GetStatus` reads.
    pub pin_lock: Option<Arc<PinLockService>>,
    /// What `SetPin` and `ChangePin` use; without it they are `Unavailable`.
    pub pin_change: Option<PinChange>,
    /// What says whether a user's PIN key is still in the TPM, for `GetStatus` (`tpm-cleared`).
    pub key_probe: Option<Arc<dyn KeyProbe>>,
    /// What makes and opens a person's passkey file; without it `SetPasskeyFile` is `Unavailable`.
    pub passkey_files: Option<Arc<dyn PasskeyFiles>>,
    /// Makes the methods an authentication runs; none by default.
    pub methods: Option<MethodFactory>,
    /// The uid of the account `linuxhello-ctap`; without it every `Ctap*` call is `Denied`.
    pub ctap_account: Option<u32>,
    /// Which users' keys the Agent holds; without it every `Ctap*` request is `Denied`.
    pub key_holders: Option<Arc<dyn KeyHolders>>,
    /// What answers an admitted CTAP2 request; [`ctap::NoProvider`] by default.
    pub ctap_backend: Option<Arc<dyn CtapBackend>>,
    /// The CTAP2 requests in flight, shared with the virtual key manager so that it ends a key's
    /// request before it removes the key (ADR-0033, decision 6); a fresh set by default.
    pub ctap_pending: Option<Pending>,
    /// What the prompt window's calls use; without it every such call is `Denied`.
    pub prompt_window: Option<PromptWindow>,
    /// What `ListFingerprints` and `DeleteFingerprint` use; without it they are `Unavailable`.
    pub fingerprints: Option<Fingerprints>,
    /// What the face calls use; without it they are `Unavailable`.
    pub faces: Option<Faces>,
    /// What `Reset` asks before a user resets their own enrolment.
    pub polkit: Option<Polkit>,
    /// The users' lists of passkeys, which `Reset` deletes from. Without it `Reset` deletes no
    /// passkey, which only a test leaves so.
    pub credential_index: Option<Arc<CredentialIndex>>,
    /// How long an authentication may take; a minute by default.
    pub auth_deadline: Option<Duration>,
    /// What tells where the caller of a `sudo` or `session` prompt is; without it no caller is
    /// asked about, which only a test does.
    pub session_probe: Option<Arc<dyn SessionProbe>>,
    /// What checks the caller's PIN before `SetUserPolicy` stores a layer (ADR-0018, amendment
    /// of 2026-12-06); without it `SetUserPolicy` is `Unavailable`.
    pub pin_verifier: Option<Arc<dyn PinVerifier>>,
}

/// The request layer `api` rebuilt by `build`, which takes it by value. Only a service that is
/// being put together calls this, before anything else holds `api`; should another holder exist,
/// `api` is returned as it is.
fn rebuilt(api: Arc<Mutex<Api>>, build: impl FnOnce(Api) -> Api) -> Arc<Mutex<Api>> {
    match Arc::try_unwrap(api) {
        Ok(api) => Arc::new(Mutex::new(build(
            api.into_inner().unwrap_or_else(PoisonError::into_inner),
        ))),
        Err(shared) => shared,
    }
}

/// Serves the Agent's state API with everything in `extras`, and the thread that applies the
/// orchestrator's reports to the state store and sends the signals.
pub async fn serve_with_extras(
    builder: connection::Builder<'_>,
    config: Config,
    user_policies: Option<UserPolicyStore>,
    extras: Extras,
) -> zbus::Result<Connection> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut service = AgentService::with_audit(
        config,
        user_policies,
        extras.audit.unwrap_or_else(Audit::none),
    )
    .with_pin_socket(extras.pin_socket)
    .with_pin_lock(extras.pin_lock);
    service.pin_change = extras.pin_change;
    service.fingerprints = extras.fingerprints;
    service.faces = extras.faces;
    service.polkit = extras.polkit;
    service.credential_index = extras.credential_index;
    service.session_probe = extras.session_probe;
    service.pin_verifier = extras.pin_verifier;
    service.passkey_files = extras.passkey_files;
    service.ctap_account = extras.ctap_account;
    service.key_holders = extras.key_holders;
    service.prompt_window = extras.prompt_window;
    if let Some(pending) = extras.ctap_pending {
        service.ctap_pending = pending;
    }
    if let Some(backend) = extras.ctap_backend {
        service.ctap_backend = backend;
    }
    service.api = rebuilt(service.api, |api| api.with_key_probe(extras.key_probe));
    if let Some(methods) = extras.methods {
        service.methods = methods;
    }
    if let Some(deadline) = extras.auth_deadline {
        service.auth_deadline = deadline;
    }
    service.updates = Some(sender);
    let callers = service.callers.clone();
    let connection = builder
        .name(AGENT_BUS_NAME)
        .serve_at(AGENT_OBJECT_PATH, service)
        .build()
        .await?;
    watch_departures(&connection, callers).await?;
    apply_updates(&connection, receiver)?;
    Ok(connection)
}

/// Applies the orchestrator's reports to the state store, one at a time, and sends the signals
/// they cause. It runs on a thread of its own, because the orchestrator runs on threads and the
/// store is behind the bus object; it ends when the service is dropped and the channel closes.
fn apply_updates(
    connection: &Connection,
    receiver: std::sync::mpsc::Receiver<AgentUpdate>,
) -> zbus::Result<()> {
    let connection = connection.clone();
    std::thread::Builder::new()
        .name("linuxhello-agent-updates".to_string())
        .spawn(move || {
            futures_lite::future::block_on(async move {
                while let Ok(report) = receiver.recv() {
                    let Ok(service) = connection
                        .object_server()
                        .interface::<_, AgentService>(AGENT_OBJECT_PATH)
                        .await
                    else {
                        continue;
                    };
                    let notes = {
                        let service = service.get().await;
                        let mut api = service.api();
                        api.job_report(report.uid, &report.prompt, report.generation, report.update)
                    };
                    for note in &notes {
                        send(&connection, note).await;
                    }
                }
            });
        })
        .map_err(|e| zbus::Error::Failure(e.to_string()))?;
    Ok(())
}

/// Whether the Agent's bus loop answers: a `GetCapabilities` call to its own name goes through the
/// bus daemon and back into the object server and the Agent's interface, and must be answered
/// within `within`. The watchdog pings the service manager only after this returns true, so a hung
/// loop, a handler that holds the interface, or one that holds the Agent's state, is a missed ping
/// (`a_bus_loop_that_answers_is_alive_and_an_absent_one_is_not`,
/// `a_bus_loop_whose_interface_is_held_is_not_alive`, R-20, #362). `Peer.Ping` would not do:
/// zbus answers it without the interface.
pub async fn bus_alive(connection: &Connection, within: std::time::Duration) -> bool {
    let ping = async {
        connection
            .call_method(
                Some(AGENT_BUS_NAME),
                AGENT_OBJECT_PATH,
                Some(AGENT_INTERFACE),
                "GetCapabilities",
                &(),
            )
            .await
            .is_ok()
    };
    let timeout = async {
        async_io::Timer::after(within).await;
        false
    };
    futures_lite::future::or(ping, timeout).await
}

/// Asks the bus for `NameOwnerChanged` and, for every unique name that loses its owner, removes
/// the prompts that connection opened and its subscriptions
/// (`a_prompt_is_removed_when_its_opener_leaves_the_bus`). The leaving connection is the first
/// argument of the signal; the sender of the signal is the bus itself. The connection's entry in
/// `callers` goes first, without waiting for the interface
/// (`cached_credentials_are_dropped_when_the_peer_leaves`).
async fn watch_departures(connection: &Connection, callers: CallerCache) -> zbus::Result<()> {
    let bus = fdo::DBusProxy::new(connection).await?;
    let mut changes = bus.receive_name_owner_changed().await?;
    let connection = connection.clone();
    // The bus connection drives its own I/O; this thread only waits for the signal. It ends
    // when the signal stream ends, that is when the connection is closed.
    std::thread::Builder::new()
        .name("linuxhello-agent-watch-departures".to_string())
        .spawn(move || {
            futures_lite::future::block_on(async move {
                while let Some(change) = changes.next().await {
                    let Ok(args) = change.args() else { continue };
                    let name = args.name().as_str();
                    if name.starts_with(':') && args.new_owner().is_none() {
                        callers.evict(name);
                        if let Ok(service) = connection
                            .object_server()
                            .interface::<_, AgentService>(AGENT_OBJECT_PATH)
                            .await
                        {
                            let notes = {
                                let service = service.get().await;
                                let mut api = service.api();
                                api.peer_left(name);
                                api.take_closures()
                            };
                            for note in &notes {
                                send(&connection, note).await;
                            }
                        }
                    }
                }
            });
        })
        .map_err(|e| zbus::Error::Failure(e.to_string()))?;
    Ok(())
}

/// How many [`off_thread`] calls may run at once. A user who sends many status calls while the TPM
/// provider is slow gets "nobody can tell" for the rest, not a thread each.
const MAX_PROBES: usize = 4;

/// How many CTAP2 requests run at once: one per key, counted apart from [`PROBES`] so that a
/// request that waits for the user does not hold up a status call.
static CTAP_REQUESTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many [`off_thread`] calls are running.
static PROBES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Runs `work` on a thread of its own and waits for it without blocking the bus thread: the thread
/// closes its end of a socket pair when done, which wakes this one. `None` when [`MAX_PROBES`] are
/// running, when no thread or socket can be had, or when `work` panicked.
async fn off_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    off_thread_counted(&PROBES, work).await
}

/// [`off_thread`], counting the running calls in `running`.
async fn off_thread_counted<T: Send + 'static>(
    running: &'static std::sync::atomic::AtomicUsize,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    /// Gives the place back when the wait ends, however it ends.
    struct Place(&'static AtomicUsize);
    impl Drop for Place {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    if running.fetch_add(1, Ordering::SeqCst) >= MAX_PROBES {
        running.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    let _place = Place(running);
    let (done, wake) = std::os::unix::net::UnixStream::pair().ok()?;
    let wake = async_io::Async::new(wake).ok()?;
    let slot = Arc::new(Mutex::new(None));
    let put = Arc::clone(&slot);
    std::thread::Builder::new()
        .name("linuxhello-probe".into())
        .spawn(move || {
            let value = work();
            *put.lock().unwrap_or_else(PoisonError::into_inner) = Some(value);
            // Dropping `done` here, or in a panic's unwinding, wakes the waiter.
            drop(done);
        })
        .ok()?;
    let _ = wake.readable().await;
    let value = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    value
}

/// The caller as the bus describes it: the uid of the sender's connection, or none when there is
/// no sender or the bus does not answer, and the sender's unique bus name from the message header
/// (the bus daemon sets it; the caller cannot). The uid comes from `callers` once the bus has
/// given it for this connection.
async fn caller_of(
    connection: &Connection,
    sender: Option<&UniqueName<'_>>,
    callers: &CallerCache,
) -> Caller {
    caller_and_process(connection, sender, callers).await.0
}

/// The caller as [`caller_of`] finds it, and its process id as the bus reports it, or `None` when
/// the bus cannot give it. Both come from one `GetConnectionCredentials` call per connection.
async fn caller_and_process(
    connection: &Connection,
    sender: Option<&UniqueName<'_>>,
    callers: &CallerCache,
) -> (Caller, Option<u32>) {
    let Some(sender) = sender else {
        return (
            Caller {
                uid: None,
                peer: None,
            },
            None,
        );
    };
    let peer = PeerName::new(sender.as_str());
    let found = callers
        .resolve(sender.as_str(), || async {
            let bus = fdo::DBusProxy::new(connection).await.ok()?;
            let credentials = bus
                .get_connection_credentials(BusName::from(sender.clone()))
                .await
                .ok()?;
            Some(Credentials {
                uid: credentials.unix_user_id()?,
                pid: credentials.process_id(),
            })
        })
        .await;
    (
        Caller {
            uid: found.map(|c| c.uid),
            peer,
        },
        found.and_then(|c| c.pid),
    )
}

/// The errors of the Agent's interface, under `io.github.LinuxHello.Error` (ADR-0014, amendment
/// 2026-11-17; the closed set is `linuxhello_dbus::ERRORS`). A client matches the name. The text
/// is fixed for every error except `InvalidPolicy`, whose text is the parser's message about the
/// caller's own policy text.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.LinuxHello.Error")]
pub enum AgentError {
    /// An error of the bus connection itself, such as a failed reply.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// The caller may not do this.
    Denied(String),
    /// A limit of the state store is reached.
    LimitReached(String),
    /// An argument is not valid.
    InvalidArgument(String),
    /// The caller's own policy text does not follow the schema.
    InvalidPolicy(String),
    /// A service the request needs is not available.
    Unavailable(String),
    /// What the Agent stored for the caller cannot be read.
    Damaged(String),
}

/// The D-Bus error for a refusal of the request layer.
fn to_bus(error: ApiError) -> AgentError {
    match error {
        ApiError::Denied => AgentError::Denied("not allowed".to_string()),
        ApiError::LimitReached => AgentError::LimitReached("limit reached".to_string()),
        ApiError::InvalidArgument => AgentError::InvalidArgument("invalid argument".to_string()),
        ApiError::InvalidPolicy(message) => AgentError::InvalidPolicy(message),
        ApiError::Unavailable => AgentError::Unavailable("unavailable".to_string()),
        ApiError::Damaged => AgentError::Damaged("the stored policy is damaged".to_string()),
    }
}

/// Sends one notification as a unicast signal to its peer. A peer that has gone away does not
/// undo the report, so a failure to send is ignored.
async fn send(connection: &Connection, note: &Notification) {
    let peer = Some(note.peer.0.as_str());
    let prompt = note.prompt_id.as_str();
    let sent = if note.signal == "Closed" {
        connection
            .emit_signal(
                peer,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                note.signal,
                &(prompt,),
            )
            .await
    } else if note.signal == "MethodsAvailable" || note.signal == "ActiveMethods" {
        connection
            .emit_signal(
                peer,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                note.signal,
                &(prompt, &note.values),
            )
            .await
    } else if note.signal == "MethodEnded" {
        let value = |at: usize| note.values.get(at).map_or("", String::as_str);
        let seconds: u32 = value(3).parse().unwrap_or(0);
        connection
            .emit_signal(
                peer,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                note.signal,
                &(prompt, value(0), value(1), value(2), seconds),
            )
            .await
    } else if note.signal == "EnrolProgress" {
        let value = |at: usize| note.values.get(at).map_or("", String::as_str);
        let number = |at: usize| value(at).parse::<u32>().unwrap_or(0);
        connection
            .emit_signal(
                peer,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                note.signal,
                &(prompt, value(0), number(1), number(2)),
            )
            .await
    } else if note.signal == "Result" {
        let value = |at: usize| note.values.get(at).map_or("", String::as_str);
        let seconds: u32 = value(2).parse().unwrap_or(0);
        connection
            .emit_signal(
                peer,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                note.signal,
                &(prompt, value(0), value(1), seconds),
            )
            .await
    } else {
        let value = note.values.first().map_or("", String::as_str);
        connection
            .emit_signal(
                peer,
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                note.signal,
                &(prompt, value),
            )
            .await
    };
    drop(sent);
}

#[interface(name = "io.github.LinuxHello.Agent1")]
impl AgentService {
    /// Opens a prompt owned by the caller. `subject_uid` is the uid being authenticated, or -1
    /// when it is not known yet.
    async fn open_prompt(
        &self,
        prompt_id: &str,
        subject_uid: i64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let subject = match subject_uid {
            -1 => None,
            uid => Some(u32::try_from(uid).map_err(|_| to_bus(ApiError::InvalidArgument))?),
        };
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let opener = header
            .sender()
            .ok_or_else(|| to_bus(ApiError::Denied))?
            .as_str()
            .to_string();
        let result = self
            .api()
            .open_prompt_from(caller, &opener, prompt_id, subject);
        self.flush(connection).await;
        result.map_err(to_bus)
    }

    /// Changes one part of a prompt's state and signals the subscribed peers. `signal` is one
    /// of `MethodsAvailable`, `ActiveMethods`, `State` and `Result`.
    async fn report_state(
        &self,
        prompt_id: &str,
        signal: &str,
        values: Vec<String>,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        let result = self.api().report_state(caller, prompt_id, signal, &values);
        self.flush(connection).await;
        for note in &result.map_err(to_bus)? {
            send(connection, note).await;
        }
        Ok(())
    }

    /// The state of a prompt: the methods available, the active method, the state and the
    /// result. The active method and the result are empty strings when there is none.
    async fn get_state(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(Vec<String>, Vec<String>, String, String, String, u32), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let reply = self.api().get_state(caller, prompt_id).map_err(to_bus)?;
        Ok((
            reply.methods,
            reply.active,
            reply.state,
            reply.result.unwrap_or_default(),
            reply.reason,
            reply.retry_after,
        ))
    }

    /// The options the key of `uid` offers now, for a browser's `authenticatorGetInfo`
    /// (ADR-0033). Only the helper's account may ask, and only for a key the Agent holds.
    async fn ctap_get_info(
        &self,
        uid: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Fields, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        self.admit_ctap(&caller, uid)?;
        Ok(self.ctap_backend.get_info(uid))
    }

    /// Creates a passkey for a browser's `authenticatorMakeCredential` (ADR-0033): the CTAP2
    /// status byte and the answer's fields.
    async fn ctap_make_credential(
        &self,
        uid: u32,
        request: u32,
        params: Fields,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<ctap::Answer, AgentError> {
        let sender = header.sender().map(|name| name.to_owned());
        self.ctap_request(
            Command::MakeCredential,
            uid,
            request,
            params,
            sender,
            connection,
        )
        .await
    }

    /// Signs in with a passkey for a browser's `authenticatorGetAssertion` (ADR-0033): the CTAP2
    /// status byte and the answer's fields.
    async fn ctap_get_assertion(
        &self,
        uid: u32,
        request: u32,
        params: Fields,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<ctap::Answer, AgentError> {
        let sender = header.sender().map(|name| name.to_owned());
        self.ctap_request(
            Command::GetAssertion,
            uid,
            request,
            params,
            sender,
            connection,
        )
        .await
    }

    /// Ends the pending request `request` of the key of `uid`: the browser cancelled it, and the
    /// pending call answers `0x2D` (ADR-0033, decision 6). Only the helper's account may cancel; a
    /// request that is not pending changes nothing.
    async fn ctap_cancel(
        &self,
        uid: u32,
        request: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        if caller.uid.is_none() || caller.uid != self.ctap_account {
            return Err(to_bus(ApiError::Denied));
        }
        self.ctap_pending.cancel(uid, request);
        Ok(())
    }

    /// Returns the version of the interface and the names of the optional members this Agent
    /// supports, so that a client can tell what it may use. Any user may ask; the answer is the
    /// same for everyone and says nothing about a prompt, a user or a file.
    ///
    /// The watchdog calls it to learn that the Agent answers ([`bus_alive`]), so it takes the
    /// state's lock for a moment: an Agent stuck while holding its state misses the ping.
    async fn get_capabilities(&self) -> (u32, Vec<String>) {
        drop(self.api());
        (
            INTERFACE_VERSION,
            CAPABILITIES
                .iter()
                .map(|name| (*name).to_string())
                .collect(),
        )
    }

    /// Registers the calling connection to be told by `PromptStarted` when a prompt it may read
    /// starts: its own user's, and for a prompt host root's login prompts (ADR-0014, amendment of
    /// 2026-11-22).
    async fn watch_prompts(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let sender = header
            .sender()
            .ok_or_else(|| to_bus(ApiError::Denied))?
            .as_str()
            .to_string();
        self.api().watch_prompts(caller, &sender).map_err(to_bus)
    }

    /// Subscribes the calling connection to the prompt's signals.
    async fn subscribe(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let sender = header
            .sender()
            .ok_or_else(|| to_bus(ApiError::Denied))?
            .as_str()
            .to_string();
        let result = self.api().subscribe(caller, &sender, prompt_id);
        self.flush(connection).await;
        result.map_err(to_bus)
    }

    /// Stops the signals of the prompt to the calling connection.
    async fn unsubscribe(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let sender = header
            .sender()
            .ok_or_else(|| to_bus(ApiError::Denied))?
            .as_str()
            .to_string();
        let result = self.api().unsubscribe(caller, &sender, prompt_id);
        self.flush(connection).await;
        result.map_err(to_bus)
    }

    /// Closes a prompt opened by the caller.
    async fn close_prompt(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let result = self.api().close_prompt(caller, prompt_id);
        self.flush(connection).await;
        result.map_err(to_bus)
    }

    /// Returns the caller's user policy as TOML text.
    async fn get_user_policy(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<String, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        self.api().get_user_policy(caller).map_err(to_bus)
    }

    /// Starts the authentication of a prompt for a context: the Agent runs the methods the
    /// context allows and reports by the signals and `GetState`. Returns at once.
    async fn authenticate(
        &self,
        prompt_id: &str,
        context: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        // The process id is the bus daemon's word about the caller, not the caller's own: it is what
        // logind is asked about when the context needs a seat.
        let (caller, process) =
            caller_and_process(connection, header.sender(), &self.callers).await;
        let start = self
            .api()
            .begin_authentication(caller, prompt_id, context)
            .map_err(to_bus)?;
        let notes = self
            .api()
            .started_notes(start.opener_uid, &start.prompt, context);
        for note in &notes {
            send(connection, note).await;
        }
        let Some(updates) = self.updates.clone() else {
            self.api().agent_report(
                start.opener_uid,
                &start.prompt,
                Update::Result(Outcome::new(PromptResult::Failure)),
            );
            return Err(to_bus(ApiError::Unavailable));
        };
        // The PIN method waits for the PIN announced for this prompt and for no other (P-46).
        let target = PinTarget {
            opener: start.opener_uid,
            prompt: start.prompt.clone(),
        };
        let methods = (self.methods)(start.subject, &target, context);
        let deadline = self.auth_deadline;
        let (prompt, opener) = (start.prompt.clone(), start.opener_uid);
        // Asked on the job's thread, never here: logind may be slow.
        let seat_check = needs_local_seat(context)
            .then(|| self.session_probe.clone())
            .flatten()
            .map(|probe| (probe, self.api().audit_handle()));
        self.spawn_job(&prompt, opener, move || {
            let mut methods = methods;
            if let Some((probe, audit)) = seat_check {
                // The PIN is never refused for this reason: it is what the TPM checks, from anywhere.
                let locality =
                    process.map_or(Locality::Unknown, |pid| probe.locality(pid, start.subject));
                if let Some(why) = locality.refusal() {
                    audit.record(Event::sensors_refused(start.subject, why));
                    methods.retain(|method| method.kind() == AuthMethod::Pin);
                }
            }
            let mut reporter = ChannelReporter {
                updates: updates.clone(),
                uid: start.opener_uid,
                prompt: start.prompt.clone(),
                generation: start.generation,
            };
            let ran = catch_unwind(AssertUnwindSafe(|| {
                Orchestrator::run(&start.rule, methods, &mut reporter, deadline, &start.stop)
            }));
            if ran.is_err() {
                // Whatever went wrong, the prompt must not stay "running" for ever.
                reporter.report(Update::Result(Outcome::new(PromptResult::Failure)));
            }
        })
    }

    /// Starts setting the caller's first PIN: the Agent waits for one PIN on the PIN socket and
    /// reports the outcome as the prompt's `Result`. Returns at once (ADR-0021, amendment
    /// 2026-11-20).
    async fn set_pin(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.start_pin_job(prompt_id, false, &header, connection)
            .await
    }

    /// Starts changing the caller's PIN: the Agent waits for the current PIN and then the new one
    /// on the PIN socket and reports the outcome as the prompt's `Result`. Returns at once.
    async fn change_pin(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.start_pin_job(prompt_id, true, &header, connection)
            .await
    }

    /// Starts setting up the caller's passkey file, the KeePassXC file that holds the portable
    /// passkeys, on a prompt the caller opened for itself (ADR-0021, amendment of 2026-12-23; #675).
    /// The Agent waits for the current PIN and then for the file's password on the PIN socket, each
    /// announced with its own `ExpectPin`. It makes the checks `ChangePin` makes and returns at once;
    /// the end is the prompt's `Result`: `success` once the file is there, the password opens it and
    /// the TPM keeps the password. Neither secret is in a message of the bus
    /// (`the_file_password_is_never_a_dbus_message_body`).
    async fn set_passkey_file(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (Some(pin_change), Some(lock), Some(updates), Some(verifier), Some(files)) = (
            self.pin_change.clone(),
            self.lock.clone(),
            self.updates.clone(),
            self.pin_verifier.clone(),
            self.passkey_files.clone(),
        ) else {
            return Err(to_bus(ApiError::Unavailable));
        };
        let has_pin = caller
            .uid
            .is_some_and(|uid| pin_change.enrolment.has_pin(uid));
        // The same checks as `ChangePin`: the caller's own prompt, a PIN set, one job at a time.
        let start = {
            let mut api = self.api();
            let start = api
                .begin_pin_change(caller, prompt_id, true, has_pin)
                .map_err(to_bus)?;
            api.set_job_action(start.opener_uid, &start.prompt, Action::PasskeyFile);
            start
        };
        // Registered before the call returns, so that a PIN sent right after it is not lost. It
        // waits for what is announced for this prompt and for no other (P-46).
        let Some(wait) = pin_change.inbox.wait_for_prompt(PinTarget {
            opener: start.opener_uid,
            prompt: start.prompt.clone(),
        }) else {
            return Err(self.end_unwaited(&start.prompt, start.opener_uid));
        };
        let (prompt, opener) = (start.prompt.clone(), start.opener_uid);
        self.spawn_job(&prompt, opener, move || {
            let job = CheckJob {
                subject: start.subject,
                wait: PIN_WAIT,
                lock: &lock,
                verifier: &*verifier,
                clock: wall_clock_seconds,
            };
            let ran = catch_unwind(AssertUnwindSafe(|| {
                run_set_passkey_file(&job, &*files, &*pin_change.enrolment, &wait, &start.stop)
            }));
            // Whatever went wrong, the prompt must not stay "running" for ever.
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        })
    }

    /// Announces that the caller, who opened the prompt, is about to send one PIN on the PIN
    /// socket. The call carries the prompt id and nothing secret.
    async fn expect_pin(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let (caller, process) =
            caller_and_process(connection, header.sender(), &self.callers).await;
        self.api()
            .expect_pin(caller, process, prompt_id, self.pin_socket.as_deref())
            .map_err(to_bus)
    }

    /// Returns the caller's enrolled fingers, by `fprintd`'s names, in the order of the closed set
    /// of ten; only ever the caller's own (ADR-0027, point 2).
    async fn list_fingerprints(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<String>, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (fingerprints, username) = self.fingerprints_of(&caller)?;
        fingerprints
            .fprintd
            .list(&username)
            .await
            .map_err(|_| to_bus(ApiError::Unavailable))
    }

    /// Starts enrolling one of the caller's fingers on a prompt the caller opened for itself: the
    /// Agent first waits for the caller's PIN on the PIN socket and checks it, counted like any
    /// other, and only then starts `fprintd`'s enrolment. Each step is an `EnrolProgress` signal
    /// and the end is `Result`. Returns at once. Without a PIN set it is `InvalidArgument`
    /// (ADR-0027, points 2 and 4).
    async fn enrol_fingerprint(
        &self,
        prompt_id: &str,
        finger: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        if !FINGERS.contains(&finger) {
            return Err(to_bus(ApiError::InvalidArgument));
        }
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (fingerprints, username) = self.fingerprints_of(&caller)?;
        let (Some(pin_change), Some(lock), Some(updates)) = (
            self.pin_change.clone(),
            self.lock.clone(),
            self.updates.clone(),
        ) else {
            return Err(to_bus(ApiError::Unavailable));
        };
        let has_pin = caller
            .uid
            .is_some_and(|uid| pin_change.enrolment.has_pin(uid));
        // The same checks as `ChangePin`: the caller's own prompt, a PIN set, one job at a time.
        let start = {
            let mut api = self.api();
            let start = api
                .begin_pin_change(caller, prompt_id, true, has_pin)
                .map_err(to_bus)?;
            api.set_job_action(start.opener_uid, &start.prompt, Action::Enrolment);
            start
        };
        // Registered before the call returns, so that a PIN sent right after it is not lost. It
        // waits for the PINs announced for this prompt and for no other (P-46).
        let Some(wait) = pin_change.inbox.wait_for_prompt(PinTarget {
            opener: start.opener_uid,
            prompt: start.prompt.clone(),
        }) else {
            return Err(self.end_unwaited(&start.prompt, start.opener_uid));
        };
        let finger = finger.to_string();
        std::thread::spawn(move || {
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let check = CheckJob {
                    subject: start.subject,
                    wait: PIN_WAIT,
                    lock: &lock,
                    verifier: &*fingerprints.verifier,
                    clock: wall_clock_seconds,
                };
                if let Err(outcome) = run_check(&check, &wait, &start.stop) {
                    return outcome;
                }
                drop(wait);
                let steps = updates.clone();
                let (uid, prompt, generation) =
                    (start.opener_uid, start.prompt.clone(), start.generation);
                let mut progress = move |step, done| {
                    let _ = steps.send(AgentUpdate {
                        uid,
                        prompt: prompt.clone(),
                        generation,
                        update: Update::Progress(step, done, 0),
                    });
                };
                futures_lite::future::block_on(fingerprints.fprintd.enrol(
                    &username,
                    &finger,
                    &start.stop,
                    &mut progress,
                ))
            }));
            // Whatever went wrong, the prompt must not stay "running" for ever.
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        });
        Ok(())
    }

    /// Starts the destructive reset after a forgotten PIN (ADR-0003, ADR-0027 point 5) on a prompt
    /// the caller opened: polkit asks the person for the account password (action
    /// `io.github.LinuxHello.reset`), root needs no polkit. Then the user's list of passkeys, and
    /// the PIN record with the wrapped root key in it, are deleted and the count of wrong PINs is cleared; the policy layer, the
    /// fingers and the face stay. Returns at once; the end is the `Result` signal.
    async fn reset(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (Some(pin_change), Some(lock), Some(updates)) = (
            self.pin_change.clone(),
            self.lock.clone(),
            self.updates.clone(),
        ) else {
            return Err(to_bus(ApiError::Unavailable));
        };
        let sender = header
            .sender()
            .ok_or_else(|| to_bus(ApiError::Denied))?
            .as_str()
            .to_string();
        let start = self.api().begin_reset(caller, prompt_id).map_err(to_bus)?;
        let polkit = self.polkit.clone();
        let index = self.credential_index.clone();
        std::thread::spawn(move || {
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let fail = |reason| Outcome {
                    reason,
                    ..Outcome::new(PromptResult::Failure)
                };
                if start.needs_polkit {
                    let answer = match &polkit {
                        Some(polkit) => {
                            futures_lite::future::block_on(polkit.check(&sender, RESET_ACTION))
                        }
                        None => Answer::Unavailable,
                    };
                    match answer {
                        Answer::Yes => {}
                        Answer::Dismissed => return Outcome::new(PromptResult::Cancelled),
                        Answer::No => return fail(PromptReason::NotRecognised),
                        Answer::Unavailable => return fail(PromptReason::None),
                    }
                }
                if start.stop.is_cancelled() {
                    return Outcome::new(PromptResult::Cancelled);
                }
                // The passkeys first (ADR-0027, point 5, step 1): the index holds the only copy
                // of their wrapped keys. The PIN is kept when that fails, so that a second reset
                // starts from the same place.
                if index.is_some_and(|index| index.delete(start.subject).is_err()) {
                    return fail(PromptReason::None);
                }
                if pin_change.enrolment.forget(start.subject).is_err() {
                    return fail(PromptReason::None);
                }
                match lock.record_pin_success(start.subject) {
                    Ok(()) => Outcome::new(PromptResult::Success),
                    Err(_) => fail(PromptReason::None),
                }
            }));
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        });
        Ok(())
    }

    /// Deletes one of the caller's fingers; a finger that is not enrolled changes nothing. No PIN
    /// is needed: removing a way in lets nobody in (ADR-0027, point 2).
    async fn delete_fingerprint(
        &self,
        finger: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        if !FINGERS.contains(&finger) {
            return Err(to_bus(ApiError::InvalidArgument));
        }
        let (fingerprints, username) = self.fingerprints_of(&caller)?;
        fingerprints
            .fprintd
            .delete(&username, finger)
            .await
            .map_err(|_| to_bus(ApiError::Unavailable))
    }

    /// Returns whether the caller has at least one face model; only ever the caller's own
    /// (ADR-0027, point 3). `Unavailable` without the face helper or without Howdy.
    async fn has_face(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<bool, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (faces, username) = self.faces_of(&caller)?;
        faces
            .helper
            .has(&username)
            .await
            .map_err(|_| to_bus(ApiError::Unavailable))
    }

    /// Deletes every face model of the caller; a caller without one changes nothing. No PIN is
    /// needed: removing a way in lets nobody in (ADR-0027, point 3,
    /// `a_caller_deletes_only_its_own_face`).
    async fn delete_face(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (faces, username) = self.faces_of(&caller)?;
        faces
            .helper
            .clear(&username)
            .await
            .map_err(|_| to_bus(ApiError::Unavailable))
    }

    /// Starts one recognition attempt for the caller's own face on a prompt the caller opened for
    /// itself; the end is `Result` (`success`, or `failure` with `not-recognised`, `too-dark` or
    /// `not-infrared`).
    /// It needs no PIN because it signs nobody in (ADR-0027, point 3,
    /// `a_face_test_signs_nobody_in`). Returns at once.
    async fn test_face(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (faces, username) = self.faces_of(&caller)?;
        let updates = self
            .updates
            .clone()
            .ok_or_else(|| to_bus(ApiError::Unavailable))?;
        let start = self
            .api()
            .begin_face_test(caller, prompt_id)
            .map_err(to_bus)?;
        std::thread::spawn(move || {
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let infrared = (faces.infrared_required)(start.opener_uid);
                faces.helper.test(&username, infrared, &start.stop)
            }));
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        });
        Ok(())
    }

    /// Starts recording a face model for the caller on a prompt the caller opened for itself: the
    /// Agent first waits for the caller's PIN on the PIN socket and checks it, counted like any
    /// other, and only then asks the face helper to record (`face_enrolment_asks_for_the_pin_first`).
    /// The step `waiting` (look at the camera) is an `EnrolProgress` signal and the end is
    /// `Result`: `success`, or `failure` with `no-face`, `too-dark` or `not-infrared`. A new model is added next to
    /// those that exist. Returns at once. Without a PIN set it is `InvalidArgument` (ADR-0027,
    /// points 3 and 4).
    async fn enrol_face(
        &self,
        prompt_id: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let (faces, username) = self.faces_of(&caller)?;
        let (Some(pin_change), Some(lock), Some(updates)) = (
            self.pin_change.clone(),
            self.lock.clone(),
            self.updates.clone(),
        ) else {
            return Err(to_bus(ApiError::Unavailable));
        };
        let has_pin = caller
            .uid
            .is_some_and(|uid| pin_change.enrolment.has_pin(uid));
        // The same checks as `EnrolFingerprint`: the caller's own prompt, a PIN set, one job at a
        // time.
        let start = {
            let mut api = self.api();
            let start = api
                .begin_pin_change(caller, prompt_id, true, has_pin)
                .map_err(to_bus)?;
            api.set_job_action(start.opener_uid, &start.prompt, Action::FaceEnrolment);
            start
        };
        // Registered before the call returns, so that a PIN sent right after it is not lost.
        let Some(wait) = pin_change.inbox.wait_for_prompt(PinTarget {
            opener: start.opener_uid,
            prompt: start.prompt.clone(),
        }) else {
            return Err(self.end_unwaited(&start.prompt, start.opener_uid));
        };
        std::thread::spawn(move || {
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let check = CheckJob {
                    subject: start.subject,
                    wait: PIN_WAIT,
                    lock: &lock,
                    verifier: &*faces.verifier,
                    clock: wall_clock_seconds,
                };
                if let Err(outcome) = run_check(&check, &wait, &start.stop) {
                    return outcome;
                }
                drop(wait);
                let _ = updates.send(AgentUpdate {
                    uid: start.opener_uid,
                    prompt: start.prompt.clone(),
                    generation: start.generation,
                    update: Update::Progress(linuxhello_dbus::EnrolStep::Waiting, 0, 0),
                });
                faces.helper.enrol(
                    &username,
                    (faces.infrared_required)(start.opener_uid),
                    &start.stop,
                )
            }));
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        });
        Ok(())
    }

    /// Returns whether the caller has a PIN, and when it was set or last changed in seconds since
    /// the Unix epoch (`0` without one); only ever the caller's own (ADR-0027, point 1).
    async fn get_pin_state(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(bool, u64), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        self.api().get_pin_state(caller).map_err(to_bus)
    }

    /// Returns the websites for which the caller has a passkey in the TPM that the Agent keeps a
    /// record of: names only, and only ever the caller's own (ADR-0027, amendment of 2026-12-22).
    async fn list_passkey_websites(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<String>, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        self.api()
            .list_passkey_websites(caller, self.credential_index.as_deref())
            .map_err(to_bus)
    }

    /// Tells the prompt window which request it must show: the request's number and the website, as
    /// the request names it. Only the window the Agent started for the caller's waiting request
    /// gets an answer (ADR-0034, point 3).
    async fn get_passkey_request(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(u64, String), AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let (_, _, waiting) = self.api().audited(&caller, found).map_err(to_bus)?;
        Ok((waiting.request, waiting.rp_id))
    }

    /// Tells the prompt window which accounts the person can pick for request `request`, newest
    /// first: the number within this request, the account name, the display name, and when the
    /// passkey was made in seconds since the Unix epoch. Empty when there is nothing to pick. Only
    /// the window the Agent started for that request gets an answer
    /// (`only_the_agents_own_window_learns_the_account_names`; ADR-0020, amendment of 2026-12-23).
    async fn get_passkey_accounts(
        &self,
        request: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<(u32, String, String, u64)>, AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let accounts = found.and_then(|(_, _, waiting)| {
            if waiting.request != request {
                return Err(ApiError::Denied);
            }
            Ok((0_u32..)
                .zip(waiting.accounts)
                .map(|(number, a)| (number, a.name, a.display_name, a.created_at))
                .collect())
        });
        self.api().audited(&caller, accounts).map_err(to_bus)
    }

    /// Tells the prompt window which notices to show for request `request`, as short codes
    /// (`linuxhello_dbus::passkey_notice`). Only the window the Agent started for that request gets
    /// an answer (`only_the_agents_own_window_learns_the_notices`; ADR-0018, amendment of
    /// 2026-12-23).
    async fn get_passkey_notices(
        &self,
        request: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<String>, AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let notices = found.and_then(|(_, _, waiting)| {
            if waiting.request != request {
                return Err(ApiError::Denied);
            }
            Ok(waiting.notices.iter().map(ToString::to_string).collect())
        });
        self.api().audited(&caller, notices).map_err(to_bus)
    }

    /// The person picked account `account` for request `request` in the prompt window. It counts
    /// once, and only from the window the Agent started for that request. It is no gesture: the
    /// request goes on waiting for one.
    async fn choose_passkey_account(
        &self,
        request: u64,
        account: u32,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let chosen = found.and_then(|(desk, uid, _)| {
            let account = usize::try_from(account).map_err(|_| ApiError::InvalidArgument)?;
            desk.choose(uid, request, account)
        });
        self.api().audited(&caller, chosen).map_err(to_bus)
    }

    /// Tells the prompt window which methods can answer request `request` now, by their names on the
    /// bus: none before the account is picked, `fingerprint` only while the reader runs for it, and `pin` when it takes a PIN. Only the
    /// window the Agent started for that request gets an answer
    /// (`the_window_learns_whether_the_reader_runs`).
    async fn get_passkey_methods(
        &self,
        request: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<String>, AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let methods = found.and_then(|(_, _, waiting)| {
            if waiting.request != request {
                return Err(ApiError::Denied);
            }
            Ok([
                (waiting.scanning, AuthMethod::Fingerprint),
                (
                    waiting.takes_pin && waiting.takes_gesture(),
                    AuthMethod::Pin,
                ),
            ]
            .into_iter()
            .filter(|(usable, _)| *usable)
            .map(|(_, method)| method.as_wire().to_string())
            .collect())
        });
        self.api().audited(&caller, methods).map_err(to_bus)
    }

    /// The person refused request `request` in the prompt window. Only the window the Agent started
    /// for that request may say so.
    async fn refuse_passkey_request(
        &self,
        request: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let refused =
            found.and_then(|(desk, uid, _)| desk.answer(uid, request, Err(NoGesture::Refused)));
        self.api().audited(&caller, refused).map_err(to_bus)
    }

    /// Announces that the prompt window is about to send one PIN on the PIN socket, for request
    /// `request`. Only the window the Agent started for that request may say so, not before the
    /// account is picked, and the PIN
    /// reaches that request alone (`a_pin_from_the_window_reaches_its_request`). The call carries
    /// the request's number and nothing secret (ADR-0021).
    async fn expect_passkey_pin(
        &self,
        request: u64,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        let (caller, found) = self.window_request(&header, connection).await;
        let (_, process) = caller_and_process(connection, header.sender(), &self.callers).await;
        let announced = found.and_then(|(_, uid, waiting)| {
            if waiting.request != request || !waiting.takes_gesture() {
                return Err(ApiError::Denied);
            }
            let pid = process.ok_or(ApiError::Denied)?;
            let socket = self.pin_socket.as_deref().ok_or(ApiError::Unavailable)?;
            socket
                .expect(Process { uid, pid }, uid, pin_target(uid, request))
                .map_err(|_| ApiError::LimitReached)
        });
        self.api().audited(&caller, announced).map_err(to_bus)
    }

    /// Returns the conditions that affect the caller, each as code, severity and sentence.
    async fn get_status(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<(String, String, String)>, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let key = self.key_answer(caller.uid).await;
        self.api().get_status_with(caller, key).map_err(to_bus)
    }

    /// Returns the conditions of the prompt's user that may be shown at the prompt in `context`,
    /// to the connection that opened it (ADR-0024 amendment of 2026-11-21).
    async fn get_prompt_status(
        &self,
        prompt_id: &str,
        context: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<(String, String, String)>, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let subject = self.api().prompt_subject(&caller, prompt_id);
        let key = self.key_answer(subject).await;
        self.api()
            .get_prompt_status_with(caller, prompt_id, context, key)
            .map_err(to_bus)
    }

    /// Returns the same conditions with the loader's detail; only root may call it.
    async fn get_status_details(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<Vec<(String, String, String, String)>, AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        let key = self.key_answer(caller.uid).await;
        self.api()
            .get_status_details_with(caller, key)
            .map_err(to_bus)
    }

    /// Returns the policy that applies to the caller as TOML text, and the paths an
    /// administrator manages.
    async fn get_effective_policy(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(String, Vec<String>), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        self.api().get_effective_policy(caller).map_err(to_bus)
    }

    /// Returns the shortest and longest PIN, and the character classes that are required and
    /// those that are disallowed.
    async fn get_pin_rules(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(u32, u32, Vec<String>, Vec<String>), AgentError> {
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        self.api()
            .get_pin_rules(caller)
            .map(|r| (r.min_length, r.max_length, r.required, r.disallowed))
            .map_err(to_bus)
    }

    /// Replaces the caller's user policy layer with `text`, or removes it when `text` is empty, on
    /// a prompt the caller opened for itself, and only after the caller's PIN, sent on the PIN
    /// socket for that prompt, was checked (ADR-0018, amendment of 2026-12-06;
    /// `user_policy_change_without_fresh_verification_is_refused`). A text that is too large or
    /// that the schema refuses is refused at the call, before any PIN is asked
    /// (`a_policy_text_the_schema_refuses_is_refused_before_any_pin`). The call then makes the
    /// checks `ChangePin` makes and returns at once; the end is the prompt's `Result`: `success`
    /// once the layer is stored, otherwise the outcome of the PIN check, or `failure` when the
    /// store refuses the text (`a_policy_that_leaves_a_context_unusable_ends_in_failure_after_the_pin`).
    async fn set_user_policy(
        &self,
        prompt_id: &str,
        text: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), AgentError> {
        self.tick(connection).await;
        let caller = caller_of(connection, header.sender(), &self.callers).await;
        // The text first, so that a typing mistake costs no PIN entry.
        if text.len() > MAX_POLICY_BYTES {
            return Err(to_bus(ApiError::InvalidArgument));
        }
        if !text.is_empty() {
            parse_layer(text).map_err(|message| to_bus(ApiError::InvalidPolicy(message)))?;
        }
        let (Some(pin_change), Some(lock), Some(updates), Some(verifier)) = (
            self.pin_change.clone(),
            self.lock.clone(),
            self.updates.clone(),
            self.pin_verifier.clone(),
        ) else {
            return Err(to_bus(ApiError::Unavailable));
        };
        let has_pin = caller
            .uid
            .is_some_and(|uid| pin_change.enrolment.has_pin(uid));
        // The same checks as `ChangePin`: the caller's own prompt, a PIN set, one job at a time.
        let start = {
            let mut api = self.api();
            let start = api
                .begin_pin_change(caller, prompt_id, true, has_pin)
                .map_err(to_bus)?;
            api.set_job_action(start.opener_uid, &start.prompt, Action::PolicyChange);
            start
        };
        // Registered before the call returns, so that a PIN sent right after it is not lost. It
        // waits for the PINs announced for this prompt and for no other (P-46).
        let Some(wait) = pin_change.inbox.wait_for_prompt(PinTarget {
            opener: start.opener_uid,
            prompt: start.prompt.clone(),
        }) else {
            return Err(self.end_unwaited(&start.prompt, start.opener_uid));
        };
        let api = Arc::clone(&self.api);
        let text = text.to_string();
        let (prompt, opener) = (start.prompt.clone(), start.opener_uid);
        self.spawn_job(&prompt, opener, move || {
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let check = CheckJob {
                    subject: start.subject,
                    wait: PIN_WAIT,
                    lock: &lock,
                    verifier: &*verifier,
                    clock: wall_clock_seconds,
                };
                if let Err(outcome) = run_check(&check, &wait, &start.stop) {
                    return outcome;
                }
                drop(wait);
                // The shared request layer is held only for the write.
                let stored = api
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .set_user_policy(caller, &text);
                Outcome::new(if stored.is_ok() {
                    PromptResult::Success
                } else {
                    PromptResult::Failure
                })
            }));
            // Whatever went wrong, the prompt must not stay "running" for ever.
            let outcome = ran.unwrap_or_else(|_| Outcome::new(PromptResult::Failure));
            let _ = updates.send(AgentUpdate {
                uid: start.opener_uid,
                prompt: start.prompt,
                generation: start.generation,
                update: Update::Result(outcome),
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{off_thread_counted, MAX_PROBES};
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[test]
    fn work_done_off_the_bus_thread_comes_back() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        let answer = futures_lite::future::block_on(off_thread_counted(&RUNNING, || 41 + 1));
        assert_eq!(answer, Some(42));
    }

    #[test]
    fn work_that_panics_is_nobody_can_tell() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        let answer: Option<u8> =
            futures_lite::future::block_on(off_thread_counted(&RUNNING, || {
                panic!("the probe failed")
            }));
        assert_eq!(answer, None);
    }

    /// R-20, #362: a flood of status calls while the TPM provider is slow makes no more than
    /// `MAX_PROBES` threads; the rest are answered "nobody can tell" at once.
    #[test]
    fn no_more_than_four_probes_run_at_once() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        // Six callers at once, each waiting on a probe that takes half a second.
        let callers: Vec<_> = (0..MAX_PROBES + 2)
            .map(|_| {
                std::thread::spawn(|| {
                    futures_lite::future::block_on(off_thread_counted(&RUNNING, || {
                        std::thread::sleep(Duration::from_millis(500));
                        true
                    }))
                })
            })
            .collect();
        let answers: Vec<Option<bool>> = callers.into_iter().map(|c| c.join().unwrap()).collect();
        assert_eq!(
            answers.iter().filter(|a| a.is_some()).count(),
            MAX_PROBES,
            "{answers:?}"
        );
        // Every place is given back: the next call runs.
        let next = futures_lite::future::block_on(off_thread_counted(&RUNNING, || 1));
        assert_eq!(next, Some(1));
    }
}
