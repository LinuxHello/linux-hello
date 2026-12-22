//! Starting and stopping the Prompt UI's unit (ADR-0034, point 2).
//!
//! In plain words: the small window that asks a person to confirm a passkey runs as a systemd
//! service of the system, one per person, so that no program of that person can get into it. Only
//! the Agent starts it, by asking systemd over the system bus. The polkit rule
//! `51-linuxhello-prompt.rules` lets the Agent's service do that for this unit and for nothing
//! else; this module never asks for anything else either
//! (`the_agent_starts_and_stops_only_the_prompt_unit_of_the_persons_uid`).
//!
//! A successful answer means that systemd accepted the job, not that the window is up. Nothing
//! calls this module yet: the calls the window makes come with the Prompt UI (#175).
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use zbus::{Connection, OwnedObjectPath};

/// The lowest uid of a person's account, the same bound as in `51-linuxhello-prompt.rules`.
const FIRST_PERSON_UID: u32 = 1000;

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
    let reply = connection
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            member,
            &(unit.as_str(), "replace"),
        )
        .await
        .map_err(PromptUnitError::Systemd)?;
    reply
        .body()
        .deserialize::<OwnedObjectPath>()
        .map(|_job| ())
        .map_err(PromptUnitError::Systemd)
}
