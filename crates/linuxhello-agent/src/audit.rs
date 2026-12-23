//! The Agent's audit trail: one structured journald record for every refused request and for
//! every change of a user's policy layer.
//!
//! An [`Event`] holds only a kind, an optional uid and fixed words written in this file. It has
//! no field for text a caller sent, so a PIN, a policy text or an argument cannot reach the
//! journal. The journal is written through its native datagram socket, which needs no `unsafe`
//! and no library. Refusal records (denied, limit reached, invalid argument) are limited per uid
//! and kind ([`RateLimiter`]) so that one user cannot fill the journal and make it drop later
//! records; when a limit has dropped records, the next record that passes is preceded by one that
//! says how many were dropped (`refusals_of_every_kind_are_limited_and_the_drops_are_counted`).
//! Policy changes are never limited. A journal that cannot be written is ignored: an audit failure must not turn a
//! refusal into a different answer, and the Agent has nowhere else to report it.
//!
//! Security properties: `refused_call_is_audited_with_uid_and_reason`,
//! `user_policy_change_is_audited_without_its_text` and `audit_events_are_rate_limited_per_uid`
//! (P-13, partly: the events that exist so far). P-27 is covered by
//! `every_unlock_signature_pin_change_and_reset_is_audited` for the same events only.
//!
//! C4 component: `auditLog` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::collections::{HashMap, VecDeque};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::api::PeerName;
use crate::bus::ctap::Command;
use crate::policy::load::Fault;
use linuxhello_dbus::PromptResult;

/// The socket the journal reads native records from.
const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

/// The identifier the records are filed under.
const IDENTIFIER: &str = "linuxhello-agent";

/// `MESSAGE_ID` of a denied request.
const ID_DENIED: &str = "5cf459c67dd74e038b68bdf2bd351737";
/// `MESSAGE_ID` of a request refused because a limit is reached.
const ID_LIMIT_REACHED: &str = "f85373d2e7914352b76b1b560ed72afd";
/// `MESSAGE_ID` of a request refused because an argument is not valid.
const ID_INVALID_ARGUMENT: &str = "f7764b2f857d4a7494efd1c62dc8099c";
/// `MESSAGE_ID` of a stored user policy layer.
const ID_USER_POLICY_SET: &str = "1afc7d18dd5441b4afe6088c4fe45cef";
/// `MESSAGE_ID` of a removed user policy layer.
const ID_USER_POLICY_REMOVED: &str = "a30a9a431e9f4e57bfc8dea8aaa2fe91";

/// `MESSAGE_ID` of a policy that fell back to PIN-only.
const ID_POLICY_PIN_ONLY: &str = "050c3a8220f349669c1a7111fad2fc6d";

/// How many uids the rate limiter remembers at most.
const MAX_TRACKED_UIDS: usize = 4096;

/// `MESSAGE_ID` of a refusal to start a sensor for a caller that is not at this machine.
const ID_SENSORS_REFUSED: &str = "c2d8a5e9f4b14a3d8e7f1b6a9d0c3e52";

/// `MESSAGE_ID` of the end of a job: a sign-in, a PIN set or change, a reset or an enrolment.
const ID_JOB_ENDED: &str = "a1c4e7f2b3d84a6f9e0c5b7d2f813a46";

/// `MESSAGE_ID` of a user's unlock window closed by the Agent (ADR-0029).
const ID_WINDOW_CLOSED: &str = "9f61c0b84d2e4a7cb3e5d18a6f20c947";

/// `MESSAGE_ID` of a close of a user's unlock window that failed (ADR-0029).
const ID_WINDOW_NOT_CLOSED: &str = "e2a4795b1c8d4f3e86a0b7d9c5f31e28";

/// `MESSAGE_ID` of a user's unlock window left closed where it would have opened (ADR-0029).
const ID_WINDOW: &str = "4be8d21f6c7a4e0d93f5a1b2c8e6d704";

/// `MESSAGE_ID` of a record that says refusal records were dropped by the rate limit.
const ID_SUPPRESSED: &str = "7d3f2c1e9b8a4f60a5e1c2d3b4a59687";

/// `MESSAGE_ID` of a passkey ceremony the Agent answered (#587).
const ID_PASSKEY: &str = "50f0657d02ee462ea07daeb261461fb3";

/// How many refusal records one uid may cause per window, for each kind of refusal.
const REFUSAL_BURST: u32 = 5;

/// The window of the refusal limit.
const REFUSAL_WINDOW: Duration = Duration::from_secs(60);

/// What a job that ended did: the actions of the Agent that change what lets a person in, or that
/// let them in (review finding R-12, #354).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// A sign-in: the authentication of a prompt.
    SignIn,
    /// The first PIN was set.
    PinSet,
    /// The PIN was changed.
    PinChange,
    /// The destructive reset of ADR-0003.
    Reset,
    /// A fingerprint was enrolled.
    Enrolment,
    /// A face model was recorded (ADR-0027, point 3; #315).
    FaceEnrolment,
    /// The settings page's face test: one recognition attempt that signs nobody in.
    FaceTest,
    /// The person's passkey file was set up (ADR-0035; #675).
    PasskeyFile,
    /// A change or removal of the user's policy layer, after the user's PIN (ADR-0018, amendment
    /// of 2026-12-06; `a_policy_change_is_recorded_with_its_own_word`).
    PolicyChange,
}

impl Action {
    /// The fixed word that names the action in the record's `LH_EVENT`.
    const fn word(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::PinSet => "pin_set",
            Self::PinChange => "pin_change",
            Self::Reset => "reset",
            Self::Enrolment => "enrolment",
            Self::FaceEnrolment => "face_enrolment",
            Self::FaceTest => "face_test",
            Self::PasskeyFile => "passkey_file",
            Self::PolicyChange => "policy_change",
        }
    }

    /// The fixed text of the record's `MESSAGE`.
    const fn message(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in ended",
            Self::PinSet => "PIN set ended",
            Self::PinChange => "PIN change ended",
            Self::Reset => "reset ended",
            Self::Enrolment => "fingerprint enrolment ended",
            Self::FaceEnrolment => "face enrolment ended",
            Self::FaceTest => "face test ended",
            Self::PasskeyFile => "passkey file set-up ended",
            Self::PolicyChange => "policy change ended",
        }
    }
}

/// Why the Agent did not start a sensor for a caller (ADR-0023, amendment of 2026-11-23, finding
/// R-04): what logind said, or that it could not be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorsRefusal {
    /// The caller's session is remote.
    Remote,
    /// The caller's session has no seat, or the caller is in no session.
    NoSeat,
    /// The caller's session is not the one in front.
    Inactive,
    /// logind is not there, did not answer in time, or said something not understood.
    Unknown,
}

impl SensorsRefusal {
    /// The fixed word that names the reason in the record's `LH_REASON`.
    const fn word(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::NoSeat => "no-seat",
            Self::Inactive => "inactive",
            Self::Unknown => "unknown",
        }
    }
}

/// Why a user's unlock window stays closed where it would have opened (ADR-0029): a fingerprint or
/// face match then opens no key until the next PIN that does open it. Each is the safe direction,
/// and each is recorded so that an administrator can see why the PIN keeps being asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowNote {
    /// The PIN was right, but writing 1 to the unlock index failed
    /// (`a_failed_window_write_still_accepts_the_pin`).
    NotOpened,
    /// A PIN was set without the Agent's TPM key, so the record has no unlock index.
    PinOnlyEnrolment,
    /// The record's unlock index was made with an earlier Agent key, which the Agent no longer has
    /// and so could not close it (`an_index_made_with_an_earlier_agent_key_is_never_opened`).
    EarlierAgentKey,
}

impl WindowNote {
    /// The fixed word of the record's `LH_REASON`.
    const fn word(self) -> &'static str {
        match self {
            Self::NotOpened => "write-failed",
            Self::PinOnlyEnrolment => "pin-only-enrolment",
            Self::EarlierAgentKey => "earlier-agent-key",
        }
    }
}

/// Why the Agent closes a user's unlock window (ADR-0029, decision 2 and 6; #502).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseCause {
    /// One of the user's sessions locked.
    Lock,
    /// The user's last session ended.
    Logout,
    /// The machine is about to suspend or hibernate.
    Suspend,
    /// The Agent started, and cannot know what happened while it was not running.
    Start,
}

impl CloseCause {
    /// The fixed word of the record's `LH_REASON`.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Logout => "logout",
            Self::Suspend => "suspend",
            Self::Start => "start",
        }
    }
}

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The caller may not do this.
    Denied,
    /// A limit of the state store is reached.
    LimitReached,
    /// An argument is not valid.
    InvalidArgument,
    /// A user policy layer was stored.
    UserPolicySet,
    /// A user policy layer was removed.
    UserPolicyRemoved,
    /// A policy could not be loaded and the Agent fell back to PIN-only; the fault says which
    /// layer was to blame.
    PolicyPinOnly(Fault),
    /// Face and fingerprint were not started for a caller that is not at this machine.
    SensorsRefused(SensorsRefusal),
    /// A job of the Agent ended with `result` for the user the record's uid names.
    JobEnded {
        /// What the job did.
        action: Action,
        /// How it ended.
        result: PromptResult,
    },
    /// The user's unlock window stays closed, for the reason given.
    Window(WindowNote),
    /// The Agent wrote 0 to the user's unlock index, for the cause given.
    WindowClosed(CloseCause),
    /// The Agent's close of the user's unlock window failed or took too long: the window is as the
    /// TPM has it, possibly still open (ADR-0029: "a missed lock").
    WindowNotClosed(CloseCause),
    /// The Agent answered a passkey ceremony of the user with a CTAP2 status (#587).
    Passkey {
        /// Which ceremony.
        command: Command,
        /// The CTAP2 status byte of the answer.
        status: u8,
        /// The provider the policy routed it to: `tpm` or `keepassxc`.
        provider: &'static str,
        /// The first 8 bytes of SHA-256 of the relying party id; never its name.
        rp_hash: [u8; 8],
    },
    /// `count` records of the refusal kind named `of` were dropped by the rate limit.
    Suppressed {
        /// The event word of the dropped records.
        of: &'static str,
        /// How many were dropped.
        count: u32,
    },
}

/// One audit record: a kind and the uid it concerns. It carries no text from a caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// What happened.
    kind: Kind,
    /// The uid of the caller, when the bus gave one.
    uid: Option<u32>,
    /// The unique bus name of the caller's connection, when the bus gave one and it has the form
    /// of one (see [`Event::with_peer`]).
    peer: Option<PeerName>,
}

impl Event {
    /// A request the caller may not make; `uid` is none when the bus gave no credentials.
    pub fn denied(uid: Option<u32>) -> Self {
        Self {
            kind: Kind::Denied,
            uid,
            peer: None,
        }
    }

    /// A request refused because a limit is reached.
    pub fn limit_reached(uid: Option<u32>) -> Self {
        Self {
            kind: Kind::LimitReached,
            uid,
            peer: None,
        }
    }

    /// A request refused because an argument is not valid.
    pub fn invalid_argument(uid: Option<u32>) -> Self {
        Self {
            kind: Kind::InvalidArgument,
            uid,
            peer: None,
        }
    }

    /// The user's policy layer was stored.
    pub fn user_policy_set(uid: u32) -> Self {
        Self {
            kind: Kind::UserPolicySet,
            uid: Some(uid),
            peer: None,
        }
    }

    /// The user's policy layer was removed.
    pub fn user_policy_removed(uid: u32) -> Self {
        Self {
            kind: Kind::UserPolicyRemoved,
            uid: Some(uid),
            peer: None,
        }
    }

    /// The policy of `uid` could not be loaded and the Agent fell back to PIN-only. Only the
    /// fault (a fixed word) is recorded, never the reason text, which can name a file or a
    /// class of a policy (`pin_only_fallback_is_audited_with_its_reason`).
    pub fn policy_pin_only(uid: u32, fault: Fault) -> Self {
        Self {
            kind: Kind::PolicyPinOnly(fault),
            uid: Some(uid),
            peer: None,
        }
    }

    /// Face and fingerprint were not started for the user `subject`, for `why`; the PIN stays.
    pub fn sensors_refused(subject: u32, why: SensorsRefusal) -> Self {
        Self {
            kind: Kind::SensorsRefused(why),
            uid: Some(subject),
            peer: None,
        }
    }

    /// A job of `action` ended with `result`; `subject` is the user it was for. Only the action
    /// and the result (fixed words) are recorded, never anything the user or the job sent.
    pub fn job_ended(subject: u32, action: Action, result: PromptResult) -> Self {
        Self {
            kind: Kind::JobEnded { action, result },
            uid: Some(subject),
            peer: None,
        }
    }

    /// A passkey ceremony of `subject` answered with `status`: the command, the provider and the
    /// first 8 bytes of the relying party's hash are recorded, never the relying party's name.
    pub fn passkey(
        subject: u32,
        command: Command,
        status: u8,
        provider: &'static str,
        rp_hash: [u8; 8],
    ) -> Self {
        Self {
            kind: Kind::Passkey {
                command,
                status,
                provider,
                rp_hash,
            },
            uid: Some(subject),
            peer: None,
        }
    }

    /// The unlock window of `subject` stays closed, because of `note`. Only the fixed word of the
    /// note is recorded.
    pub fn window(subject: u32, note: WindowNote) -> Self {
        Self {
            kind: Kind::Window(note),
            uid: Some(subject),
            peer: None,
        }
    }

    /// The Agent closed the unlock window of `subject`, because of `cause`
    /// (`unlock_ends_when_the_session_locks_or_the_user_logs_out`).
    pub fn window_closed(subject: u32, cause: CloseCause) -> Self {
        Self {
            kind: Kind::WindowClosed(cause),
            uid: Some(subject),
            peer: None,
        }
    }

    /// The close of the unlock window of `subject`, because of `cause`, failed: it is never reported
    /// as closed (`a_failed_close_is_audited_and_never_reported_as_closed`).
    pub fn window_not_closed(subject: u32, cause: CloseCause) -> Self {
        Self {
            kind: Kind::WindowNotClosed(cause),
            uid: Some(subject),
            peer: None,
        }
    }

    /// `count` refusal records of `uid` of the kind `of` were dropped by the rate limit.
    fn suppressed(uid: u32, of: &'static str, count: u32) -> Self {
        Self {
            kind: Kind::Suppressed { of, count },
            uid: Some(uid),
            peer: None,
        }
    }

    /// The same event for the connection `peer`, the unique bus name the bus daemon gave the
    /// caller (see [`PeerName`]: it has no form that could carry a caller's own text, P-13).
    #[must_use]
    pub fn with_peer(self, peer: Option<PeerName>) -> Self {
        Self { peer, ..self }
    }

    /// The journal fields of the record, in the order they are written: `PRIORITY`,
    /// `SYSLOG_IDENTIFIER`, `MESSAGE_ID`, `LH_EVENT`, `LH_UID` (only with a uid), `LH_PEER`
    /// (only with a bus name), `LH_OUTCOME` and `MESSAGE`. Names and words are fixed and contain no newline.
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let (priority, message_id, event, outcome, message) = match self.kind {
            Kind::Denied => ("4", ID_DENIED, "denied", "refused", "request denied"),
            Kind::LimitReached => (
                "4",
                ID_LIMIT_REACHED,
                "limit_reached",
                "refused",
                "request refused: limit reached",
            ),
            Kind::InvalidArgument => (
                "4",
                ID_INVALID_ARGUMENT,
                "invalid_argument",
                "refused",
                "request refused: invalid argument",
            ),
            Kind::UserPolicySet => (
                "5",
                ID_USER_POLICY_SET,
                "user_policy_set",
                "done",
                "user policy layer stored",
            ),
            Kind::UserPolicyRemoved => (
                "5",
                ID_USER_POLICY_REMOVED,
                "user_policy_removed",
                "done",
                "user policy layer removed",
            ),
            Kind::PolicyPinOnly(_) => (
                "4",
                ID_POLICY_PIN_ONLY,
                "policy_pin_only",
                "fallback",
                "policy fell back to PIN-only",
            ),
            Kind::SensorsRefused(_) => (
                "4",
                ID_SENSORS_REFUSED,
                "sensors_refused",
                "refused",
                "face and fingerprint not started: the caller is not at this machine",
            ),
            Kind::JobEnded { action, result } => (
                match result {
                    PromptResult::Success => "5",
                    PromptResult::Cancelled => "6",
                    PromptResult::Failure | PromptResult::LockedOut => "4",
                },
                ID_JOB_ENDED,
                action.word(),
                result.as_wire(),
                action.message(),
            ),
            Kind::Window(_) => (
                "4",
                ID_WINDOW,
                "window_closed_kept",
                "fallback",
                "unlock window left closed: the PIN will be asked for again",
            ),
            Kind::WindowClosed(_) => (
                "6",
                ID_WINDOW_CLOSED,
                "window_closed",
                "done",
                "unlock window closed",
            ),
            Kind::WindowNotClosed(_) => (
                "3",
                ID_WINDOW_NOT_CLOSED,
                "window_not_closed",
                "failed",
                "unlock window could not be closed: it stays as the TPM has it until the next close or reboot",
            ),
            Kind::Passkey { status, .. } => (
                if status == 0 { "5" } else { "4" },
                ID_PASSKEY,
                "passkey",
                if status == 0 { "done" } else { "refused" },
                "passkey ceremony answered",
            ),
            Kind::Suppressed { .. } => (
                "4",
                ID_SUPPRESSED,
                "suppressed",
                "limited",
                "refusal records dropped by the rate limit",
            ),
        };
        let mut fields = vec![
            ("PRIORITY", priority.to_string()),
            ("SYSLOG_IDENTIFIER", IDENTIFIER.to_string()),
            ("MESSAGE_ID", message_id.to_string()),
            ("LH_EVENT", event.to_string()),
        ];
        if let Some(uid) = self.uid {
            fields.push(("LH_UID", uid.to_string()));
        }
        if let Some(peer) = &self.peer {
            fields.push(("LH_PEER", peer.as_str().to_string()));
        }
        if let Kind::SensorsRefused(why) = self.kind {
            fields.push(("LH_REASON", why.word().to_string()));
        }
        if let Kind::Window(note) = self.kind {
            fields.push(("LH_REASON", note.word().to_string()));
        }
        if let Kind::WindowClosed(cause) | Kind::WindowNotClosed(cause) = self.kind {
            fields.push(("LH_REASON", cause.word().to_string()));
        }
        if let Kind::PolicyPinOnly(fault) = self.kind {
            fields.push(("LH_FAULT", fault.word().to_string()));
        }
        if let Kind::Passkey {
            command,
            status,
            provider,
            rp_hash,
        } = self.kind
        {
            let command = match command {
                Command::MakeCredential => "make_credential",
                Command::GetAssertion => "get_assertion",
            };
            fields.push(("LH_COMMAND", command.to_string()));
            fields.push(("LH_STATUS", format!("0x{status:02x}")));
            fields.push(("LH_PROVIDER", provider.to_string()));
            let hex: String = rp_hash.iter().map(|b| format!("{b:02x}")).collect();
            fields.push(("LH_RP_HASH", hex));
        }
        if let Kind::Suppressed { of, count } = self.kind {
            fields.push(("LH_SUPPRESSED_EVENT", of.to_string()));
            fields.push(("LH_SUPPRESSED_COUNT", count.to_string()));
        }
        fields.push(("LH_OUTCOME", outcome.to_string()));
        fields.push(("MESSAGE", message.to_string()));
        fields
    }
}

/// Where audit records go.
pub trait AuditSink: Send + Sync {
    /// Records one event. It cannot fail toward the caller: a sink drops what it cannot write.
    fn record(&self, event: &Event);
}

/// A sink that drops every event.
struct NullSink;

impl AuditSink for NullSink {
    /// Drops the event.
    fn record(&self, _event: &Event) {}
}

/// A sink that writes native journal records to the journal's datagram socket.
pub struct JournalSink {
    /// The socket to send to.
    path: PathBuf,
}

impl JournalSink {
    /// A sink for the system journal.
    pub fn journal() -> Self {
        Self::at(JOURNAL_SOCKET)
    }

    /// A sink for a datagram socket at `path`, for tests.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl AuditSink for JournalSink {
    /// Sends the fields as `KEY=value` lines in one datagram and ignores any error: an audit
    /// failure must not change the answer to the caller, and there is nowhere else to report it.
    fn record(&self, event: &Event) {
        let mut buffer = String::new();
        for (key, value) in event.fields() {
            buffer.push_str(key);
            buffer.push('=');
            buffer.push_str(&value);
            buffer.push('\n');
        }
        if let Ok(socket) = UnixDatagram::unbound() {
            drop(socket.send_to(buffer.as_bytes(), &self.path));
        }
    }
}

/// A per-uid limit on how many events pass in a window.
pub struct RateLimiter {
    /// How many events one uid may cause per window.
    max: u32,
    /// The length of the window.
    window: Duration,
    /// For each uid, the times of its allowed events inside the window.
    seen: HashMap<u32, VecDeque<Instant>>,
    /// For each uid, how many events were refused since one last passed.
    dropped: HashMap<u32, u32>,
}

impl RateLimiter {
    /// A limiter that allows `max` events per uid in any `window`.
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            seen: HashMap::new(),
            dropped: HashMap::new(),
        }
    }

    /// How many events of `uid` were refused since the last one passed; starts counting again from
    /// zero.
    pub fn take_dropped(&mut self, uid: u32) -> u32 {
        self.dropped.remove(&uid).unwrap_or(0)
    }

    /// Whether an event of `uid` at `now` may pass. Remembers at most 4096 uids: a new uid that
    /// finds the table full first evicts the uids whose events are all older than the window,
    /// and is refused when none is.
    pub fn allow(&mut self, uid: u32, now: Instant) -> bool {
        let window = self.window;
        let is_recent = |time: &Instant| now.saturating_duration_since(*time) < window;
        if !self.seen.contains_key(&uid) && self.seen.len() >= MAX_TRACKED_UIDS {
            self.seen
                .retain(|_, times| times.back().is_some_and(is_recent));
            if self.seen.len() >= MAX_TRACKED_UIDS {
                return false;
            }
            self.dropped
                .retain(|tracked, _| self.seen.contains_key(tracked));
        }
        let times = self.seen.entry(uid).or_default();
        while times.front().is_some_and(|time| !is_recent(time)) {
            times.pop_front();
        }
        if times.len() < self.max as usize {
            times.push_back(now);
            true
        } else {
            if self.dropped.len() < MAX_TRACKED_UIDS || self.dropped.contains_key(&uid) {
                let count = self.dropped.entry(uid).or_default();
                *count = count.saturating_add(1);
            }
            false
        }
    }
}

/// The audit trail of the request layer: a sink and the limits on refusal records.
pub struct Audit {
    /// Where the records go.
    sink: Box<dyn AuditSink>,
    /// The limit on refusal records per uid: denied, limit reached, invalid argument, a job
    /// that ended without success and a refusal to start a sensor each have their own, so a flood of one kind does not hide
    /// another.
    limiters: Mutex<[RateLimiter; 5]>,
}

impl Audit {
    /// An audit trail that writes to `sink`.
    pub fn new(sink: Box<dyn AuditSink>) -> Self {
        Self {
            sink,
            limiters: Mutex::new(std::array::from_fn(|_| {
                RateLimiter::new(REFUSAL_BURST, REFUSAL_WINDOW)
            })),
        }
    }

    /// An audit trail that writes to the system journal.
    pub fn journal() -> Self {
        Self::new(Box::new(JournalSink::journal()))
    }

    /// An audit trail that records nothing.
    pub fn none() -> Self {
        Self::new(Box::new(NullSink))
    }

    /// Records an event. A refusal event, or the end of a job that did not succeed, with a uid
    /// passes only within the per-uid limit of its kind, and the first one that passes after some were dropped is preceded by a record that
    /// says how many; every other event is recorded.
    pub fn record(&self, event: Event) {
        let slot = match event.kind {
            Kind::Denied => Some((0, "denied")),
            Kind::LimitReached => Some((1, "limit_reached")),
            Kind::InvalidArgument => Some((2, "invalid_argument")),
            Kind::JobEnded { result, .. } if result != PromptResult::Success => {
                Some((3, "job_ended"))
            }
            Kind::SensorsRefused(_) => Some((4, "sensors_refused")),
            _ => None,
        };
        if let (Some((index, word)), Some(uid)) = (slot, event.uid) {
            let mut limiters = self.limiters.lock().unwrap_or_else(PoisonError::into_inner);
            if !limiters[index].allow(uid, Instant::now()) {
                return;
            }
            let dropped = limiters[index].take_dropped(uid);
            drop(limiters);
            if dropped > 0 {
                self.sink.record(&Event::suppressed(uid, word, dropped));
            }
        }
        self.sink.record(&event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;

    /// A sink that keeps the events it is given.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<Event>>>);

    impl AuditSink for Recorder {
        fn record(&self, event: &Event) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    #[test]
    fn journal_record_has_the_native_fields() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("journal");
        let socket = UnixDatagram::bind(&path).unwrap();
        let sink = JournalSink::at(&path);

        sink.record(&Event::denied(Some(1000)));
        let mut buffer = [0u8; 2048];
        let size = socket.recv(&mut buffer).unwrap();
        let text = std::str::from_utf8(&buffer[..size]).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        assert!(lines.contains(&"PRIORITY=4"));
        assert!(lines.contains(&"SYSLOG_IDENTIFIER=linuxhello-agent"));
        assert!(lines.contains(&"LH_EVENT=denied"));
        assert!(lines.contains(&"LH_UID=1000"));
        assert!(lines.contains(&"LH_OUTCOME=refused"));
        assert!(lines.iter().any(|line| line.starts_with("MESSAGE=")));
        let id = lines
            .iter()
            .find_map(|line| line.strip_prefix("MESSAGE_ID="))
            .unwrap();
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(lines.len(), text.matches('\n').count());

        sink.record(&Event::denied(None));
        let size = socket.recv(&mut buffer).unwrap();
        let text = std::str::from_utf8(&buffer[..size]).unwrap();
        assert!(!text.contains("LH_UID="));
    }

    #[test]
    fn rate_limiter_forgets_a_uid_after_the_window() {
        let mut limiter = RateLimiter::new(5, Duration::from_secs(60));
        let now = Instant::now();
        for _ in 0..5 {
            assert!(limiter.allow(1000, now));
        }
        assert!(!limiter.allow(1000, now));
        assert!(limiter.allow(1001, now));
        assert!(limiter.allow(1000, now + Duration::from_secs(61)));
    }

    #[test]
    fn refusals_of_every_kind_are_limited_and_the_drops_are_counted() {
        // R-12, #354: only invalid-argument records were limited, so a local user could fill the
        // journal with denied or limit-reached ones.
        let recorder = Recorder::default();
        let audit = Audit::new(Box::new(recorder.clone()));
        for _ in 0..50 {
            audit.record(Event::denied(Some(1000)));
            audit.record(Event::limit_reached(Some(1000)));
            audit.record(Event::invalid_argument(Some(1000)));
        }
        let seen = recorder.0.lock().unwrap().len();
        assert_eq!(seen, 3 * usize::try_from(REFUSAL_BURST).unwrap(), "{seen}");
        // Another user is not held back, and a record without a uid is not limited.
        audit.record(Event::denied(Some(1001)));
        for _ in 0..10 {
            audit.record(Event::denied(None));
        }
        assert_eq!(recorder.0.lock().unwrap().len(), seen + 11);
    }

    #[test]
    fn the_drop_count_comes_before_the_next_record_that_passes() {
        let mut limiter = RateLimiter::new(2, Duration::from_secs(60));
        let now = Instant::now();
        for _ in 0..2 {
            assert!(limiter.allow(7, now));
        }
        for _ in 0..4 {
            assert!(!limiter.allow(7, now));
        }
        assert!(limiter.allow(7, now + Duration::from_secs(61)));
        assert_eq!(limiter.take_dropped(7), 4);
        assert_eq!(limiter.take_dropped(7), 0, "counting starts again");
        let fields = Event::suppressed(7, "denied", 4).fields();
        assert!(fields.contains(&("LH_SUPPRESSED_COUNT", "4".to_string())));
        assert!(fields.contains(&("LH_SUPPRESSED_EVENT", "denied".to_string())));
    }

    #[test]
    fn events_are_recorded_by_the_audit_trail() {
        let recorder = Recorder::default();
        let audit = Audit::new(Box::new(recorder.clone()));
        audit.record(Event::denied(None));
        assert_eq!(*recorder.0.lock().unwrap(), vec![Event::denied(None)]);
    }

    #[test]
    fn a_policy_change_is_recorded_with_its_own_word() {
        let event = Event::job_ended(1000, Action::PolicyChange, PromptResult::Success);
        let fields = event.fields();
        assert!(
            fields.iter().any(|(_, value)| value == "policy_change"),
            "{fields:?}"
        );
        assert!(
            !fields.iter().any(|(_, value)| value == "pin_change"),
            "{fields:?}"
        );
    }
}
