//! Starting and stopping the Prompt UI's unit, and asking which unit a caller is in (ADR-0034,
//! point 2 and the amendment of 2026-12-22).
//!
//! In plain words: the small window that asks a person to confirm a passkey runs as a systemd
//! service of the system, one per person, so that no program of that person can get into it. Only
//! the Agent starts it, by asking systemd over the system bus. The polkit rule
//! `51-linuxhello-prompt.rules` lets the Agent's service do that for this unit and for nothing
//! else; this module never starts or stops anything else either
//! (`the_agent_starts_and_stops_only_the_prompt_unit_of_the_persons_uid`).
//!
//! The Agent's sandbox hides other users' processes, so systemd also says which unit a caller's
//! process is in. Where the bus gives a handle to the process (`ProcessFD`, D-Bus 1.16), the
//! question is about that very process. Where it gives only a process number, which can be reused,
//! the caller is at most [`PromptPeer::Unpinned`].
//!
//! A successful answer means that systemd accepted the job, not that the window is up.
//! It also starts the socket of the KeePassXC bridge, the program that opens a person's file of
//! portable passkeys, and asks the bridge over it ([`SystemdBridge`], ADR-0035; #700). That socket is
//! left as it is afterwards: only root and the Agent can connect to it.
//!
//! [`SystemdWindow`] and [`window_check`] join this to the waiting requests and to the window's calls
//! (#639), and the Agent's `main` uses both (#649).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::collections::BTreeSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use linuxhello_kpxc_bridge::client::{self, ClientError};
use linuxhello_kpxc_bridge::wire::{Answer, Named, Operation, Request};
use zbus::fdo::{self, ConnectionCredentials};
use zbus::names::{BusName, UniqueName};
use zbus::zvariant::DynamicType;
use zbus::{Connection, Fd, Message, OwnedObjectPath};
use zeroize::Zeroizing;

use super::WindowCheck;
use crate::methods::pin::enrol::PasskeyFiles;
use crate::passkey::portable::Bridge;
use crate::passkey::window::WindowUnit;
use crate::promptpeer::{is_the_agents_prompt, PromptPeer};

/// The lowest uid of a person's account, the same bound as in `51-linuxhello-prompt.rules`.
const FIRST_PERSON_UID: u32 = 1000;

/// How long the bus and systemd may take to say who a caller is, before it is refused, and to accept
/// the start or the stop of a window.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// systemd's error for a unit it does not know.
const NO_SUCH_UNIT: &str = "org.freedesktop.systemd1.NoSuchUnit";

/// Why a unit was not started or stopped.
#[derive(Debug)]
pub enum PromptUnitError {
    /// The uid is not a person's account, so systemd was not asked.
    NotAPerson,
    /// systemd refused, or could not be asked.
    Systemd(zbus::Error),
}

/// Asks systemd to start the prompt of `uid`.
///
/// # Errors
///
/// [`PromptUnitError`] when `uid` is below 1000 or systemd does not accept the job.
pub async fn start_prompt(connection: &Connection, uid: u32) -> Result<(), PromptUnitError> {
    ask(connection, "StartUnit", uid, &unit_name(uid)).await
}

/// Asks systemd to stop the prompt of `uid`.
///
/// # Errors
///
/// [`PromptUnitError`] when `uid` is below 1000 or systemd does not accept the job.
pub async fn stop_prompt(connection: &Connection, uid: u32) -> Result<(), PromptUnitError> {
    ask(connection, "StopUnit", uid, &unit_name(uid)).await
}

/// Asks systemd to start the socket of the KeePassXC bridge of `uid`. A socket that is there already
/// stays as it is.
///
/// # Errors
///
/// [`PromptUnitError`] when `uid` is below 1000 or systemd does not accept the job.
pub async fn start_bridge(connection: &Connection, uid: u32) -> Result<(), PromptUnitError> {
    let unit = format!("linuxhello-kpxc-bridge@{uid}.socket");
    ask(connection, "StartUnit", uid, &unit).await
}

/// Whether systemd says that it knows no prompt unit of `uid`. It forgets the unit when the window
/// ends (`CollectMode=` in the unit), so after an accepted start this means that the window has
/// ended. Any other error, and no answer, is `false`: nobody knows then
/// (`only_a_unit_systemd_does_not_know_counts_as_ended`).
pub async fn prompt_ended(connection: &Connection, uid: u32) -> bool {
    let unit = unit_name(uid);
    matches!(
        manager(connection, "GetUnit", &(unit.as_str(),)).await,
        Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == NO_SUCH_UNIT
    )
}

/// The name of the prompt unit of `uid`.
fn unit_name(uid: u32) -> String {
    format!("linuxhello-prompt@{uid}.service")
}

/// One call of systemd's manager about `unit`, a unit of `uid`.
async fn ask(
    connection: &Connection,
    member: &str,
    uid: u32,
    unit: &str,
) -> Result<(), PromptUnitError> {
    if uid < FIRST_PERSON_UID {
        return Err(PromptUnitError::NotAPerson);
    }
    let reply = manager(connection, member, &(unit, "replace"))
        .await
        .map_err(PromptUnitError::Systemd)?;
    reply
        .body()
        .deserialize::<OwnedObjectPath>()
        .map(|_job| ())
        .map_err(PromptUnitError::Systemd)
}

/// The prompt window as systemd's unit. Its calls block the thread they are made on, the one of the
/// request that needs the window, for at most five seconds
/// (`the_adapter_starts_and_stops_the_unit_and_reports_a_refusal`).
pub struct SystemdWindow {
    /// The Agent's connection to the system bus.
    connection: Connection,
}

impl SystemdWindow {
    /// The windows that systemd starts, asked over `connection`.
    #[must_use]
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }
}

impl WindowUnit for SystemdWindow {
    fn start(&self, uid: u32) -> bool {
        let asked = async { start_prompt(&self.connection, uid).await.ok() };
        futures_lite::future::block_on(within_limit(asked)).is_some()
    }

    fn stop(&self, uid: u32) {
        let asked = async { stop_prompt(&self.connection, uid).await.ok() };
        if futures_lite::future::block_on(within_limit(asked)).is_none() {
            // The request has ended, so the window gets no answer any more, but it may still show.
            eprintln!("linuxhello-agent: systemd did not accept the stop of a prompt window");
        }
    }

    fn ended(&self, uid: u32) -> bool {
        let asked = async { Some(prompt_ended(&self.connection, uid).await) };
        futures_lite::future::block_on(within_limit(asked)).unwrap_or(false)
    }
}

/// The KeePassXC bridge as systemd's socket, one per person. A call blocks the thread it is made on,
/// the one of the request that needs the bridge: at most five seconds for systemd, five for the socket
/// to appear, and [`client::ANSWER_LIMIT`] for the answer.
pub struct SystemdBridge {
    /// The Agent's connection to the system bus.
    connection: Connection,
    /// Where systemd makes the sockets.
    directory: PathBuf,
}

impl SystemdBridge {
    /// The bridges that systemd starts, asked over `connection`, with their sockets in `directory`
    /// ([`client::SOCKET_DIRECTORY`] outside a test).
    #[must_use]
    pub fn new(connection: Connection, directory: impl Into<PathBuf>) -> Self {
        Self {
            connection,
            directory: directory.into(),
        }
    }

    /// Asks the bridge of `uid` for one thing.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; [`ClientError::Failed`] also when systemd does not accept the start.
    pub fn ask(&self, uid: u32, request: &Request) -> Result<Answer, ClientError> {
        let started = async { start_bridge(&self.connection, uid).await.ok() };
        futures_lite::future::block_on(within_limit(started)).ok_or(ClientError::Failed)?;
        let socket = client::socket_of(&self.directory, uid);
        client::ask(&socket, request, client::ANSWER_LIMIT)
    }
}

impl Bridge for SystemdBridge {
    fn ask(&self, uid: u32, request: &Request) -> Result<Answer, ClientError> {
        SystemdBridge::ask(self, uid, request)
    }
}

impl PasskeyFiles for SystemdBridge {
    /// Why the bridge refused goes to the journal; it names neither the password nor the file's content.
    fn set_up(&self, uid: u32, password: Zeroizing<String>) -> bool {
        let request = Request {
            password,
            operation: Operation::SetUp,
        };
        match self.ask(uid, &request) {
            Ok(_) => true,
            Err(error) => {
                eprintln!("linuxhello-agent: the passkey file was not set up: {error}");
                false
            }
        }
    }

    fn list(&self, uid: u32, password: Zeroizing<String>) -> Option<Vec<Named>> {
        let request = Request {
            password,
            operation: Operation::ListAll,
        };
        match self.ask(uid, &request) {
            Ok(Answer::AllListed(passkeys)) => Some(passkeys),
            Ok(_) => None,
            Err(error) => {
                eprintln!(
                    "linuxhello-agent: the list of portable passkeys was not renewed: {error}"
                );
                None
            }
        }
    }
}

/// The check of the prompt window's calls that asks the bus and systemd ([`prompt_peer`]).
#[must_use]
pub fn window_check() -> WindowCheck {
    Arc::new(|connection, caller, waiting| {
        Box::pin(async move { prompt_peer(&connection, &caller, &waiting).await })
    })
}

/// What the Agent may take the connection `caller` for. The bus is asked anew: the answer rests on
/// the label and the process handle, which the cache of callers does not keep.
pub async fn prompt_peer(
    connection: &Connection,
    caller: &UniqueName<'_>,
    waiting: &BTreeSet<u32>,
) -> PromptPeer {
    let asked = async {
        let bus = fdo::DBusProxy::new(connection).await.ok()?;
        let credentials = bus
            .get_connection_credentials(BusName::from(caller.clone()))
            .await
            .ok()?;
        Some(prompt_peer_of(connection, &credentials, waiting).await)
    };
    within_limit(asked).await.unwrap_or(PromptPeer::Refused)
}

/// What the Agent may take a caller with these `credentials` for. A fact that is missing, and an
/// answer that does not come, refuse it (`a_caller_systemd_cannot_place_is_refused`). With a
/// process handle only the handle is asked about, never the number.
pub async fn prompt_peer_of(
    connection: &Connection,
    credentials: &ConnectionCredentials,
    waiting: &BTreeSet<u32>,
) -> PromptPeer {
    let (Some(uid), Some(label)) = (
        credentials.unix_user_id(),
        credentials
            .linux_security_label()
            .and_then(|label| std::str::from_utf8(label).ok()),
    ) else {
        return PromptPeer::Refused;
    };
    let (unit, peer) = if let Some(process) = credentials.process_fd() {
        let asked = unit_of_handle(connection, Fd::from(process));
        (within_limit(asked).await, PromptPeer::Pinned)
    } else if let Some(pid) = credentials.process_id() {
        let asked = unit_of_number(connection, pid);
        (within_limit(asked).await, PromptPeer::Unpinned)
    } else {
        return PromptPeer::Refused;
    };
    match unit {
        Some(unit) if is_the_agents_prompt(label, unit.as_str(), uid, waiting) => peer,
        _ => PromptPeer::Refused,
    }
}

/// The unit of the process that `process` points at.
async fn unit_of_handle(connection: &Connection, process: Fd<'_>) -> Option<OwnedObjectPath> {
    let reply = manager(connection, "GetUnitByPIDFD", &(process,))
        .await
        .ok()?;
    let (unit, _name, _invocation): (OwnedObjectPath, String, Vec<u8>) =
        reply.body().deserialize().ok()?;
    Some(unit)
}

/// The unit of the process that has the number `pid` now.
async fn unit_of_number(connection: &Connection, pid: u32) -> Option<OwnedObjectPath> {
    let reply = manager(connection, "GetUnitByPID", &(pid,)).await.ok()?;
    reply.body().deserialize().ok()
}

/// The answer, or `None` when it takes longer than [`ANSWER_LIMIT`].
async fn within_limit<T>(answer: impl Future<Output = Option<T>>) -> Option<T> {
    futures_lite::future::or(answer, async {
        async_io::Timer::after(ANSWER_LIMIT).await;
        None
    })
    .await
}

/// One call of systemd's manager.
async fn manager<B>(connection: &Connection, member: &str, body: &B) -> zbus::Result<Message>
where
    B: serde::Serialize + DynamicType,
{
    connection
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            member,
            body,
        )
        .await
}
