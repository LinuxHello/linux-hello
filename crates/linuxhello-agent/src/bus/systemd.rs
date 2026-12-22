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
//! [`SystemdWindow`] and [`window_check`] join this to the waiting requests and to the window's calls
//! (#639). The Agent's `main` uses neither until the Prompt UI exists (#175).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use zbus::fdo::{self, ConnectionCredentials};
use zbus::names::{BusName, UniqueName};
use zbus::zvariant::DynamicType;
use zbus::{Connection, Fd, Message, OwnedObjectPath};

use super::WindowCheck;
use crate::passkey::window::WindowUnit;
use crate::promptpeer::{is_the_agents_prompt, PromptPeer};

/// The lowest uid of a person's account, the same bound as in `51-linuxhello-prompt.rules`.
const FIRST_PERSON_UID: u32 = 1000;

/// How long the bus and systemd may take to say who a caller is, before it is refused, and to accept
/// the start or the stop of a window.
const ANSWER_LIMIT: Duration = Duration::from_secs(5);

/// Why the unit was not started or stopped.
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
    ask(connection, "StartUnit", uid).await
}

/// Asks systemd to stop the prompt of `uid`.
///
/// # Errors
///
/// [`PromptUnitError`] when `uid` is below 1000 or systemd does not accept the job.
pub async fn stop_prompt(connection: &Connection, uid: u32) -> Result<(), PromptUnitError> {
    ask(connection, "StopUnit", uid).await
}

/// One call of systemd's manager about the prompt unit of `uid`.
async fn ask(connection: &Connection, member: &str, uid: u32) -> Result<(), PromptUnitError> {
    if uid < FIRST_PERSON_UID {
        return Err(PromptUnitError::NotAPerson);
    }
    let unit = format!("linuxhello-prompt@{uid}.service");
    let reply = manager(connection, member, &(unit.as_str(), "replace"))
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
