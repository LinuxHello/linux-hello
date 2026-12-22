//! The Agent asks systemd to start and stop the Prompt UI's unit, `linuxhello-prompt@<uid>.service`,
//! and asks nothing else of it (ADR-0034, point 2; P-69). The bus is a real private `dbus-daemon`
//! and systemd is a fake on it that records what it is asked. Needs the `dbus-daemon` binary
//! (package `dbus-daemon`).

mod common;

use std::sync::{Arc, Mutex};

use common::{connect, run, Daemon};
use linuxhello_agent::bus::systemd::{start_prompt, stop_prompt, PromptUnitError};
use zbus::connection::Builder;
use zbus::{fdo, OwnedObjectPath};

/// Every call the fake systemd got: the member, the unit and the job mode.
type Asked = Arc<Mutex<Vec<(&'static str, String, String)>>>;

/// The fake `org.freedesktop.systemd1.Manager`.
struct Manager {
    /// What it was asked.
    asked: Asked,
    /// Whether it refuses, as systemd does when polkit says no.
    refuse: bool,
}

impl Manager {
    /// Records the call and answers with a job, or refuses.
    fn job(
        &self,
        member: &'static str,
        unit: String,
        mode: String,
    ) -> fdo::Result<OwnedObjectPath> {
        self.asked.lock().unwrap().push((member, unit, mode));
        if self.refuse {
            return Err(fdo::Error::AccessDenied("not allowed".into()));
        }
        Ok(OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").expect("a valid path"))
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    async fn start_unit(&self, name: String, mode: String) -> fdo::Result<OwnedObjectPath> {
        self.job("StartUnit", name, mode)
    }

    async fn stop_unit(&self, name: String, mode: String) -> fdo::Result<OwnedObjectPath> {
        self.job("StopUnit", name, mode)
    }
}

/// A fake systemd on the private bus; the connection keeps it there.
async fn systemd(daemon: &Daemon, refuse: bool) -> (zbus::Connection, Asked) {
    let asked = Asked::default();
    let manager = Manager {
        asked: asked.clone(),
        refuse,
    };
    let connection = Builder::address(daemon.address.as_str())
        .serve_at("/org/freedesktop/systemd1", manager)
        .name("org.freedesktop.systemd1")
        .build()
        .await
        .expect("the fake systemd");
    (connection, asked)
}

#[test]
fn the_agent_starts_and_stops_only_the_prompt_unit_of_the_persons_uid() {
    let daemon = Daemon::start();
    run(async {
        let (_fake, asked) = systemd(&daemon, false).await;
        let agent = connect(&daemon).await;
        start_prompt(&agent, 1000).await.expect("started");
        stop_prompt(&agent, 1001).await.expect("stopped");
        assert_eq!(
            *asked.lock().unwrap(),
            [
                (
                    "StartUnit",
                    "linuxhello-prompt@1000.service".to_string(),
                    "replace".to_string()
                ),
                (
                    "StopUnit",
                    "linuxhello-prompt@1001.service".to_string(),
                    "replace".to_string()
                ),
            ]
        );
    });
}

#[test]
fn the_agent_asks_systemd_nothing_for_a_uid_that_is_not_a_persons() {
    let daemon = Daemon::start();
    run(async {
        let (_fake, asked) = systemd(&daemon, false).await;
        let agent = connect(&daemon).await;
        for uid in [0, 1, 999] {
            let started = start_prompt(&agent, uid).await;
            assert!(matches!(started, Err(PromptUnitError::NotAPerson)), "{uid}");
            let stopped = stop_prompt(&agent, uid).await;
            assert!(matches!(stopped, Err(PromptUnitError::NotAPerson)), "{uid}");
        }
        assert!(asked.lock().unwrap().is_empty());
    });
}

#[test]
fn a_systemd_that_refuses_is_reported_as_a_failure() {
    let daemon = Daemon::start();
    run(async {
        let (_fake, asked) = systemd(&daemon, true).await;
        let agent = connect(&daemon).await;
        let started = start_prompt(&agent, 1000).await;
        assert!(matches!(started, Err(PromptUnitError::Systemd(_))));
        assert_eq!(asked.lock().unwrap().len(), 1);
    });
}

#[test]
fn the_agent_profile_allows_starting_and_stopping_units_and_no_other_call_to_systemd() {
    let profile = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../security/apparmor/linuxhello-agent"
    ))
    .expect("the profile");
    let rules: Vec<&str> = profile
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    let text = rules.join(" ");
    let wanted = "dbus send bus=system path=/org/freedesktop/systemd1 \
                  interface=org.freedesktop.systemd1.Manager member={StartUnit,StopUnit} \
                  peer=(name=org.freedesktop.systemd1),";
    let normal = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(normal.contains(wanted), "{normal}");
    // That rule is the only mention of systemd's bus name or objects in the profile.
    let others = normal.replace(wanted, "");
    assert!(!others.contains("org.freedesktop.systemd1"), "{others}");
    assert!(!others.contains("/org/freedesktop/systemd1"), "{others}");
}
