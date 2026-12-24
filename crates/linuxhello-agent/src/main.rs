//! linuxhello-agent: serves the Agent's state API on the system bus until it is stopped.
//!
//! It claims `io.github.LinuxHello.Agent1` and exports the object of ADR-0012 and ADR-0014. The
//! bus policy decides who may own the name, so a start by any user but the Agent's own fails.
//! It puts the parts together: the sign-in methods (PIN, fingerprint and face), the passkey back
//! end, the PIN socket of ADR-0021 and the virtual key that follows the session. Each asks the
//! user's merged policy (`Api::policy_of`: the defaults, the admin layers and the user's layer),
//! and a layer that cannot be trusted leaves the PIN alone and is audited. The Agent opens no TPM:
//! it calls the TPM provider over its socket.
//!
//! Its own configuration is one variable that the unit sets, `LINUXHELLO_PROMPT_HOSTS`: the
//! accounts, such as the login screen's, that may read any prompt.
//!
//! C4 container: `agent` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use linuxhello_agent::agentkey::{AgentKey, AgentKeyStore, Origin};
use linuxhello_agent::audit::Audit;
use linuxhello_agent::bus::ctap::Pending;
use linuxhello_agent::bus::logind::{
    watch, watch_sessions, LogindFront, LogindProbe, LogindSessions,
};
use linuxhello_agent::bus::polkit::Polkit;
use linuxhello_agent::bus::systemd::{window_check, SystemdBridge, SystemdWindow};
use linuxhello_agent::bus::{
    bus_alive, serve_with_extras, Extras, Faces, Fingerprints, PinChange, PromptWindow,
};
use linuxhello_agent::credindex::CredentialIndex;
use linuxhello_agent::methods::face::{infrared_required, FaceHelper, FaceMethod};
use linuxhello_agent::methods::fingerprint::{FingerprintMethod, Fprintd};
use linuxhello_agent::methods::pin::enrol::PasskeyFiles;
use linuxhello_agent::methods::pin::tpm::TpmVerifier;
use linuxhello_agent::methods::pin::{
    opens_window, CachedKeyProbe, KeyAwareVerifier, KeyProbe, PinInbox, PinMethod, PinVerifier,
};
use linuxhello_agent::methods::username_of;
use linuxhello_agent::orchestrator::Method;
use linuxhello_agent::passkey::portable::{Bridge, PasskeyFile, PortablePasskeys, Renewal};
use linuxhello_agent::passkey::window::{
    fingerprint_may_answer, Desk, PinCheck, SensorCheck, WindowPresence,
};
use linuxhello_agent::passkey::{PasskeyBackend, Route, TpmKeys};
use linuxhello_agent::pinlock::service::{wall_clock_seconds, Limits, PinLockService};
use linuxhello_agent::pinlock::store::PinLockFile;
use linuxhello_agent::pinrecord::PinRecordStore;
use linuxhello_agent::pinsocket::{PinSocket, PinTarget};
use linuxhello_agent::policy::load;
use linuxhello_agent::policy::user_store::UserPolicyStore;
use linuxhello_agent::state::{prompt_hosts_from, Config};
use linuxhello_agent::unlock::{Closer, UnlockEvent, UnlockState};
use linuxhello_agent::vkey::{CtapHelper, HeldKeys, VirtualKeys};
use linuxhello_dbus::notify::{watchdog_interval, Notifier};
use linuxhello_dbus::CTAP_ACCOUNT;
use linuxhello_kpxc_bridge::client::SOCKET_DIRECTORY;
use linuxhello_tpm_provider::client::TpmClient;
use zbus::connection::Builder;
use zbus::Connection;

/// The root directory where user policy subdirectories are located.
const USER_POLICY_ROOT: &str = "/var/lib/linuxhello/users";

/// The directory of the admin policy layer, owned by root.
const ADMIN_POLICY_DIR: &str = "/etc/linuxhello/policy.d";

/// The PIN socket (ADR-0021), in the runtime directory the unit creates for the Agent's user.
const PIN_SOCKET: &str = "/run/linuxhello/pin.sock";

/// The methods an authentication of the user `subject` on the prompt `target` in `context` runs: face and fingerprint when the
/// account has a name in `/etc/passwd` (a method that is not installed reports itself unavailable
/// and is not offered), and the PIN. The face asks for an infrared camera when the user's policy,
/// read from `policies` at each authentication, says so (#141). The PIN method is offered only when
/// a verifier can check a PIN; a right PIN opens the user's unlock window only when `context` is
/// the login or the lock screen ([`opens_window`], ADR-0029).
fn methods_of(
    subject: u32,
    target: &PinTarget,
    context: &str,
    inbox: &Arc<PinInbox>,
    lock: &Arc<PinLockService>,
    verifier: &Arc<dyn PinVerifier>,
    policies: &UserPolicyStore,
) -> Vec<Box<dyn Method>> {
    // The PIN method waits for the PIN announced for this prompt and for no other; when the prompt
    // already has a wait, there is no PIN method (P-46).
    let mut methods: Vec<Box<dyn Method>> = PinMethod::for_prompt(
        subject,
        target.clone(),
        inbox,
        Arc::clone(lock),
        Arc::clone(verifier),
        wall_clock_seconds,
    )
    .into_iter()
    .map(|method| Box::new(method.opening_the_window(opens_window(context))) as Box<dyn Method>)
    .collect();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    if let Some(name) = username_of(subject, &passwd) {
        let infrared = infrared_required(&policies.policy_of(subject));
        methods.push(Box::new(FaceMethod::new(&name, infrared)));
        methods.push(Box::new(FingerprintMethod::new(name)));
    }
    methods
}

/// The presence check of the passkey requests (#649; ADR-0020, ADR-0034): each request on `desk`
/// opens the prompt window of its user and takes one gesture, the PIN or a fingerprint. The PIN is
/// taken from the same `inbox`, counted in the same `lock` and stretched by the same `verifier` as
/// for a sign-in; the TPM judges it when the passkey is used. The reader runs only when the policy from `policies` allows a fingerprint and
/// `keys` say that a match would open the root key.
fn passkey_presence(
    desk: Arc<Desk>,
    window: SystemdWindow,
    inbox: Arc<PinInbox>,
    lock: Arc<PinLockService>,
    verifier: Arc<dyn PinVerifier>,
    policies: UserPolicyStore,
    keys: Arc<TpmKeys>,
) -> WindowPresence {
    let has_pin = Arc::clone(&verifier);
    WindowPresence::new(
        desk,
        Arc::new(window),
        Arc::new(move |uid| has_pin.available(uid)),
    )
    .with_pin(PinCheck {
        inbox,
        lock,
        verifier,
        clock: wall_clock_seconds,
    })
    .with_sensor(SensorCheck::new(
        Arc::new(move |uid| fingerprint_may_answer(&policies.policy_of(uid))),
        Arc::new(move |uid| keys.match_opens(uid)),
        Arc::new(|uid| {
            account_name(uid).map(|name| Box::new(FingerprintMethod::new(name)) as Box<dyn Method>)
        }),
    ))
}

/// The account name of `uid` for the finger calls of the settings page, read from `/etc/passwd`
/// at each call so that an account added since the Agent started is found. It is the same small
/// read of a local file that [`methods_of`] makes for every authentication; it runs on the bus
/// thread and does not wait on anything else.
fn account_name(uid: u32) -> Option<String> {
    username_of(
        uid,
        &std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
    )
}

/// The prompt hosts of `LINUXHELLO_PROMPT_HOSTS`, which the unit sets in a drop-in that the
/// greeter's installer writes (ADR-0016, amendment of 2026-11-29). Read once, at start; a name
/// that is left out is said on standard error, which goes to the journal.
fn prompt_hosts() -> Vec<u32> {
    let value = std::env::var("LINUXHELLO_PROMPT_HOSTS").ok();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let (hosts, problems) = prompt_hosts_from(value.as_deref(), &passwd);
    for problem in problems {
        eprintln!("linuxhello-agent: LINUXHELLO_PROMPT_HOSTS: {problem}; left out");
    }
    hosts
}

/// The socket of the TPM provider (ADR-0021): the Agent reaches the TPM through it and links no TPM
/// library. Nothing serves it yet, so a PIN cannot be checked until the provider runs; and until a
/// user has a record the PIN method is not offered to them at all.
const TPM_SOCKET: &str = "/run/linuxhello-tpm/tpm.sock";

/// The file that keeps the Agent's own TPM key A (ADR-0029, decision 4), in the state directory.
const AGENT_KEY_FILE: &str = "/var/lib/linuxhello/agent-key.toml";

/// The Agent's TPM key A, from its file, or made now through the provider when there is no file
/// or it cannot be trusted. Only then does it wait for the provider, for [`KEY_WAIT`] at most (#741).
/// `None` when it can be neither read nor made, for example when no provider runs: PINs then work
/// as before, with no unlock window, until the next start.
fn agent_key() -> Option<Arc<AgentKey>> {
    let store = AgentKeyStore::new(AGENT_KEY_FILE, rustix::process::getuid().as_raw());
    match store.load_or_make(|auth| {
        wait_for_the_provider(KEY_WAIT);
        TpmClient::new(TPM_SOCKET).make_agent_key(auth)
    }) {
        Ok((key, origin)) => {
            if origin == Origin::Made {
                eprintln!(
                    "linuxhello-agent: made a new Agent TPM key; unlock windows made with an earlier one stay closed until the PIN is set again"
                );
            }
            Some(Arc::new(key))
        }
        Err(error) => {
            eprintln!(
                "linuxhello-agent: no Agent TPM key ({error:?}); a PIN opens no unlock window until the next start"
            );
            None
        }
    }
}

/// How long the Agent waits before it listens to logind again after the bus closed.
const LOGIND_RETRY: Duration = Duration::from_secs(5);

/// How long the Agent waits at its start for the TPM provider to answer before it closes every
/// window. systemd starts the provider first, but counts it as started before it listens, so the
/// Agent's first close could otherwise find no provider and leave a window open (seen in the test
/// VM after every boot, `unlock-window.sh`).
const PROVIDER_WAIT: Duration = Duration::from_secs(10);

/// How long the Agent waits for the TPM provider when it has to make its own key. Shorter than
/// [`PROVIDER_WAIT`], because nobody can reach the Agent meanwhile.
const KEY_WAIT: Duration = Duration::from_secs(3);

/// How often the Agent asks the TPM provider whether it answers, while it waits at its start.
const PROVIDER_POLL: Duration = Duration::from_millis(200);

/// Waits until the TPM provider answers, or until `limit` has passed. What needs the provider is
/// tried either way: a close that still finds none is audited as not closed.
fn wait_for_the_provider(limit: Duration) {
    let until = std::time::Instant::now() + limit;
    while TpmClient::new(TPM_SOCKET).limits().is_err() && std::time::Instant::now() < until {
        std::thread::sleep(PROVIDER_POLL);
    }
}

/// Starts the unlock state manager on a thread of its own (#502): once the TPM provider answers
/// ([`wait_for_the_provider`]), it closes every user's unlock window, because the Agent cannot know what happened while it was not running, and then on
/// every lock, logout and suspend that logind announces. When the system bus closes it listens
/// again after [`LOGIND_RETRY`]; a lock it missed meanwhile leaves that window as the TPM has it.
fn close_unlock_windows(closer: Arc<dyn Closer>) {
    let state = UnlockState::new(closer, Arc::new(LogindSessions::system()))
        .with_audit(Arc::new(Audit::journal()));
    std::thread::spawn(move || {
        wait_for_the_provider(PROVIDER_WAIT);
        state.handle(UnlockEvent::Started);
        loop {
            let watched = futures_lite::future::block_on(watch(None, |event| {
                state.handle(event);
            }));
            if let Err(error) = watched {
                eprintln!("linuxhello-agent: cannot listen to logind: {error}");
            }
            std::thread::sleep(LOGIND_RETRY);
        }
    });
}

/// Starts the virtual key manager on a thread of its own (ADR-0025, decision 3; #533, #567): it
/// keeps a user's virtual key only while that user's session is in front on its seat and unlocked.
/// It creates no key before its first complete reading of logind (decision 4). When the system bus
/// closes it removes every key it asked for, because it can no longer follow logind (fail closed),
/// and listens again after [`LOGIND_RETRY`]; the same set of keys lives across the retries.
/// Before it removes a key it ends that key's CTAP2 request in `pending` (ADR-0033, decision 6;
/// #570). Returns the keys it holds, which the `Ctap*` members serve requests for.
fn follow_virtual_keys(pending: Pending) -> HeldKeys {
    let mut keys = VirtualKeys::new(CtapHelper::system());
    keys.on_removal(Box::new(move |uid| pending.end_key(uid)));
    let holders = keys.holders();
    std::thread::spawn(move || {
        let front = LogindFront::system();
        loop {
            let watched = futures_lite::future::block_on(watch_sessions(None, || {
                keys.refresh(front.sessions());
            }));
            if let Err(error) = watched {
                eprintln!("linuxhello-agent: cannot listen to logind: {error}");
            }
            keys.refresh(None);
            std::thread::sleep(LOGIND_RETRY);
        }
    });
    holders
}

/// The uid of the uhid helper's account `linuxhello-ctap`, the only caller the `Ctap*` members
/// serve (ADR-0033, decision 2), read once from `/etc/passwd`. A missing account, or one that is
/// root, leaves it unknown, and every `Ctap*` call is then `Denied` (fail closed).
fn ctap_account() -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let (accounts, problems) = prompt_hosts_from(Some(CTAP_ACCOUNT), &passwd);
    for problem in problems {
        eprintln!("linuxhello-agent: the security key helper's account: {problem}");
    }
    accounts.first().copied()
}

/// The file that keeps the PIN lockout records across a restart, in the state directory.
const PIN_LOCK_FILE: &str = "/var/lib/linuxhello/pinlock.toml";

/// A path that cannot exist, so that loading "the admin layers alone" finds no user layer.
const NO_USER_LAYER: &str = "/nonexistent/linuxhello/policy.toml";

/// The Agent's PIN lock: the limits of the admin layers and the defaults (one set for the whole
/// machine; a stricter limit in a user's own layer is not honoured yet), and the records of the
/// lockout file. The policy is read once, here: a change applies at the next start.
fn pin_lock() -> PinLockService {
    let owner = rustix::process::getuid().as_raw();
    let policy = load(Path::new(ADMIN_POLICY_DIR), Path::new(NO_USER_LAYER), 0);
    // The TPM locks every key after its own number of wrong tries; the Agent keeps its limit below
    // it. Asked once, here: a provider that is not running yet leaves the policy's limit as it is.
    let tpm_tries = TpmClient::new(TPM_SOCKET)
        .limits()
        .ok()
        .map(|limits| limits.max_tries);
    PinLockService::start_capped(
        PinLockFile::new(PIN_LOCK_FILE, owner),
        Limits::from_policy(&policy),
        tpm_tries,
    )
}

/// When the TPM's limit could not be read at start (the provider is a separate service and may not
/// be listening yet), asks again every two seconds for a few minutes and lowers the Agent's limit
/// when it answers: a cap that never applied after boot would let a user make more wrong tries than
/// the TPM allows before the TPM locks every user (R-02, #345).
fn cap_when_the_tpm_answers(lock: Arc<PinLockService>) {
    std::thread::spawn(move || {
        for _ in 0..150 {
            std::thread::sleep(Duration::from_secs(2));
            if let Ok(limits) = TpmClient::new(TPM_SOCKET).limits() {
                lock.apply_tpm_limit(limits.max_tries, wall_clock_seconds());
                return;
            }
        }
    });
}

/// Binds the PIN socket and serves it on a thread, and returns it so that `ExpectPin` can announce
/// PINs to it. A PIN is not used anywhere yet, so a socket that cannot be bound is reported on
/// standard error and the Agent goes on serving the bus (`ExpectPin` is then `Unavailable`); the
/// slice that wires the PIN verifier decides whether that stays so.
fn serve_pin_socket(inbox: Arc<PinInbox>) -> Option<Arc<PinSocket>> {
    let owner = rustix::process::getuid().as_raw();
    match PinSocket::bind(Path::new(PIN_SOCKET), owner) {
        Ok(socket) => {
            let socket = Arc::new(socket);
            // An accepted PIN goes to the PIN method that waits for its user; if none does, it is
            // wiped here.
            PinSocket::serve_forever(Arc::clone(&socket), move |submission| {
                inbox.deliver_to(&submission.target, submission.pin);
            });
            Some(socket)
        }
        Err(error) => {
            eprintln!("linuxhello-agent: the PIN socket is not available: {error}");
            None
        }
    }
}

/// On `SIGTERM` (systemd stops the unit) or `SIGINT` (a terminal), saves the count of wrong PINs
/// that is still pending and exits with success, instead of ending at once and losing that count
/// (`PinLockService::stop`). When the handler cannot be installed, the Agent says so and runs on:
/// a stop then ends it at once, as it did before the handler existed.
fn stop_on_signal(lock: Arc<PinLockService>) {
    use signal_hook::consts::{SIGINT, SIGTERM};
    let mut signals = match signal_hook::iterator::Signals::new([SIGTERM, SIGINT]) {
        Ok(signals) => signals,
        Err(error) => {
            eprintln!("linuxhello-agent: cannot catch SIGTERM, a stop may lose a pending count of wrong PINs: {error}");
            return;
        }
    };
    std::thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            eprintln!("linuxhello-agent: stopping on signal {signal}");
            lock.stop();
            std::process::exit(0);
        }
    });
}

/// Connects to the system bus, claims the Agent's name and serves until the process is stopped.
///
/// # Errors
///
/// Any error of connecting to the bus or claiming the name, such as the bus policy refusing it.
async fn run() -> zbus::Result<()> {
    let inbox = Arc::new(PinInbox::default());
    let lock = Arc::new(pin_lock());
    stop_on_signal(Arc::clone(&lock));
    if !lock.tpm_limit_known() {
        cap_when_the_tpm_answers(Arc::clone(&lock));
    }
    let mut tpm = TpmVerifier::new(
        PinRecordStore::new(USER_POLICY_ROOT, rustix::process::getuid().as_raw()),
        TPM_SOCKET,
    )
    .with_audit(Arc::new(Audit::journal()));
    let mut passkey_keys = TpmKeys::new(
        PinRecordStore::new(USER_POLICY_ROOT, rustix::process::getuid().as_raw()),
        TPM_SOCKET,
    );
    if let Some(agent) = agent_key() {
        passkey_keys = passkey_keys.with_agent_key(Arc::clone(&agent));
        tpm = tpm.with_agent_key(agent);
    }
    // The file of portable passkeys, which only the KeePassXC bridge opens (ADR-0035, #675), and the list
    // of what is in it (#710). On a connection of its own, like the prompt window's.
    let bridge = Arc::new(SystemdBridge::new(
        Connection::system().await?,
        SOCKET_DIRECTORY,
    ));
    let agent_uid = rustix::process::getuid().as_raw();
    let renewal = Arc::new(Renewal::new(
        Arc::new(PortablePasskeys::new(USER_POLICY_ROOT, agent_uid)),
        PinRecordStore::new(USER_POLICY_ROOT, agent_uid),
        TPM_SOCKET,
        Arc::clone(&bridge) as Arc<dyn PasskeyFiles>,
    ));
    let tpm = Arc::new(tpm.with_portable_passkeys(Arc::clone(&renewal)));
    close_unlock_windows(Arc::clone(&tpm) as Arc<dyn Closer>);
    let ctap_pending = Pending::default();
    // One index for the passkey requests and for `Reset`, so that both take turns writing it.
    let credential_index = Arc::new(CredentialIndex::new(
        USER_POLICY_ROOT,
        rustix::process::getuid().as_raw(),
    ));
    let key_holders = follow_virtual_keys(ctap_pending.clone());
    // One probe for the status (`tpm-cleared`) and for whether an attempt offers the PIN, so that
    // both say the same and the TPM is asked once per window (#336).
    let key_probe: Arc<dyn KeyProbe> = Arc::new(CachedKeyProbe::new(Arc::clone(&tpm)));
    let verifier: Arc<dyn PinVerifier> =
        Arc::new(KeyAwareVerifier::new(tpm.clone(), Arc::clone(&key_probe)));
    let verifier_for_fingers = Arc::clone(&verifier);
    let verifier_for_pin_change = Arc::clone(&verifier);
    let pin_socket = serve_pin_socket(Arc::clone(&inbox));
    let store = UserPolicyStore::new(USER_POLICY_ROOT).with_admin_layer(ADMIN_POLICY_DIR, 0);
    let policies = store.clone();
    let policies_for_faces = store.clone();
    let policies_for_passkeys = store.clone();
    let passkey_keys = Arc::new(passkey_keys);
    // The websites routed to KeePassXC sign in with the passkeys in the person's file (#580).
    let portable = PasskeyFile::new(
        Arc::clone(&passkey_keys),
        renewal,
        Arc::clone(&bridge) as Arc<dyn Bridge>,
    );
    // The requests that wait for the prompt window: the presence check puts them there, and the
    // window's calls read them.
    let desk = Arc::new(Desk::default());
    // Its own connection, because the Agent's is made only once everything it serves exists.
    let presence = passkey_presence(
        Arc::clone(&desk),
        SystemdWindow::new(Connection::system().await?),
        Arc::clone(&inbox),
        Arc::clone(&lock),
        Arc::clone(&verifier),
        store.clone(),
        Arc::clone(&passkey_keys),
    );
    let extras = Extras {
        audit: Some(Audit::journal()),
        pin_socket,
        pin_lock: Some(Arc::clone(&lock)),
        key_probe: Some(key_probe),
        pin_change: Some(PinChange {
            inbox: Arc::clone(&inbox),
            enrolment: tpm,
        }),
        methods: Some(Arc::new(move |subject, target, context| {
            methods_of(
                subject, target, context, &inbox, &lock, &verifier, &policies,
            )
        })),
        auth_deadline: None,
        // The finger calls of the settings page.
        fingerprints: Some(Fingerprints {
            fprintd: Fprintd::default(),
            username_of: Arc::new(account_name),
            verifier: Arc::clone(&verifier_for_fingers),
        }),
        // The face calls of the settings page, through the face helper (#315).
        faces: Some(Faces {
            helper: FaceHelper::default(),
            username_of: Arc::new(account_name),
            verifier: verifier_for_fingers,
            infrared_required: Arc::new(move |uid| {
                infrared_required(&policies_for_faces.policy_of(uid))
            }),
        }),
        polkit: Some(Polkit::default()),
        passkey_files: Some(bridge),
        // A `sudo` or `session` caller must be at this machine for a sensor to start (ADR-0023,
        // amendment of 2026-11-23; R-04, #347): logind is asked on the system bus.
        session_probe: Some(Arc::new(LogindProbe::system())),
        // The PIN that `SetUserPolicy` asks before it stores a layer (ADR-0018, amendment of
        // 2026-12-06).
        pin_verifier: Some(Arc::clone(&verifier_for_pin_change)),
        // The CTAP2 members (ADR-0033, #558, #570): only the helper's account, only for a key the
        // virtual key manager holds; a removed key's request ends first. The back end serves
        // TPM passkeys routed by the user's policy (#587), resident ones kept in each user's
        // Credential Index next to the PIN record (#588). Each asks the person through the prompt
        // window; one that systemd does not start refuses the request (#649).
        ctap_account: ctap_account(),
        key_holders: Some(Arc::new(key_holders)),
        ctap_backend: Some(Arc::new(
            PasskeyBackend::new(
                passkey_keys,
                Arc::new(presence),
                Arc::new(move |uid, rp_id| Route::of(&policies_for_passkeys.policy_of(uid), rp_id)),
                Arc::new(Audit::journal()),
            )
            .with_index(Arc::clone(&credential_index))
            .with_portable(Arc::new(portable)),
        )),
        ctap_pending: Some(ctap_pending),
        // Only the window that systemd runs for a waiting request may make these calls (P-75).
        prompt_window: Some(PromptWindow {
            desk,
            check: window_check(),
        }),
        credential_index: Some(credential_index),
    };
    let connection = serve_with_extras(
        Builder::system(),
        Config::new(prompt_hosts()),
        Some(store),
        extras,
    )
    .await?;
    // Under a watchdog (WatchdogSec= in the unit) the Agent tells the service manager it is alive,
    // but only after its own bus loop has answered; without one it just serves.
    match (Notifier::from_env(), watchdog_interval()) {
        (Some(notifier), Some(interval)) => loop {
            if bus_alive(&connection, interval).await {
                if let Err(error) = notifier.watchdog() {
                    eprintln!("linuxhello-agent: the watchdog ping failed: {error}");
                }
            } else {
                eprintln!("linuxhello-agent: the bus loop did not answer; no watchdog ping");
            }
            async_io::Timer::after(interval).await;
        },
        _ => std::future::pending::<()>().await,
    }
    Ok(())
}

/// The AppArmor profile the Agent must run under.
const PROFILE: &str = "linuxhello-agent";

/// Whether `label`, the text of a label file, says the Agent's profile enforces this process:
/// `linuxhello-agent (enforce)`, or a stack of it with `unconfined`, as Ubuntu 26.04 starts the
/// unit (`linuxhello-agent//&unconfined (enforce)`), which enforces exactly the Agent's profile.
/// A complain-mode or mixed label, another profile, a child profile and `unconfined` alone do not
/// count (`only_the_agents_profile_in_enforce_mode_counts`, P-24).
fn enforced(label: &str) -> bool {
    linuxhello_dbus::confinement::enforced(label, PROFILE)
}

/// Before anything holds a secret: makes the process not dumpable, so that neither a core file nor
/// another process of the Agent's user can read its memory, and refuses to run unless the Agent's
/// AppArmor profile enforces it. The unit checks the profile too, before the start; this check
/// also covers a start outside the unit (AGENTS.md invariant 3,
/// `agent_refuses_to_start_without_enforced_apparmor_profile`).
///
/// # Errors
///
/// The reason the Agent must not run, for its standard error.
fn guard() -> Result<(), String> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("cannot mark the process not dumpable: {e}"))?;
    match linuxhello_dbus::confinement::own_label() {
        Some(label) if enforced(&label) => Ok(()),
        label => Err(format!(
            "refusing to start: the AppArmor profile linuxhello-agent does not enforce this process (its label is {:?})",
            label.as_deref().map_or("unknown", |l| l.trim_end_matches(['\n', '\0']))
        )),
    }
}

fn main() -> ExitCode {
    if let Err(reason) = guard() {
        eprintln!("linuxhello-agent: {reason}");
        return ExitCode::FAILURE;
    }
    match futures_lite::future::block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("linuxhello-agent: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::enforced;

    #[test]
    fn only_the_agents_profile_in_enforce_mode_counts() {
        assert!(enforced("linuxhello-agent (enforce)\n"));
        assert!(enforced("linuxhello-agent (enforce)"));
        assert!(enforced("linuxhello-agent//&unconfined (enforce)\n"));
        assert!(enforced("unconfined//&linuxhello-agent (enforce)\n"));
        for label in [
            "",
            "unconfined",
            "unconfined\n",
            "linuxhello-agent (complain)\n",
            "linuxhello-agent (kill)\n",
            "linuxhello-agent//howdy (enforce)\n",
            "linuxhello-tpm-provider (enforce)\n",
            "linuxhello-agent (enforce) extra",
            "linuxhello-agent//&unconfined (mixed)\n",
            "linuxhello-agent//&other (enforce)\n",
            "unconfined//&unconfined (enforce)\n",
            "linuxhello-agent//&linuxhello-agent//howdy (enforce)\n",
        ] {
            assert!(!enforced(label), "{label:?}");
        }
    }
}
