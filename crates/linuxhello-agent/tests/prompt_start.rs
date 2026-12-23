//! The Agent asks systemd to start and stop the Prompt UI's unit, `linuxhello-prompt@<uid>.service`,
//! and asks nothing else of it (ADR-0034, point 2; P-69). The bus is a real private `dbus-daemon`
//! and systemd is a fake on it that records what it is asked. Needs the `dbus-daemon` binary
//! (package `dbus-daemon`).

mod common;

use std::sync::{Arc, Mutex};

use common::{connect, run, Daemon};
use linuxhello_agent::bus::systemd::{
    prompt_ended, start_bridge, start_prompt, stop_prompt, PromptUnitError, SystemdBridge,
};
use zbus::connection::Builder;
use zbus::{fdo, OwnedObjectPath};

/// Every call the fake systemd got: the member, the unit and the job mode.
type Asked = Arc<Mutex<Vec<(&'static str, String, String)>>>;

/// The errors of the fake's `GetUnit`, under systemd's names.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.systemd1")]
enum UnitError {
    /// An error of the bus itself.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// systemd does not know the unit: it never ran, or it has ended.
    NoSuchUnit(String),
    /// Any other refusal.
    UnitMasked(String),
}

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

    /// Knows the window of 1000 alone, and refuses to speak about the one of 1002.
    async fn get_unit(&self, name: String) -> Result<OwnedObjectPath, UnitError> {
        match name.as_str() {
            "linuxhello-prompt@1000.service" => {
                Ok(OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/a").expect("a path"))
            }
            "linuxhello-prompt@1002.service" => Err(UnitError::UnitMasked(name)),
            _ => Err(UnitError::NoSuchUnit(name)),
        }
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
fn only_a_unit_systemd_does_not_know_counts_as_ended() {
    let daemon = Daemon::start();
    run(async {
        let agent = connect(&daemon).await;
        // Without systemd nobody can say that the window ended.
        assert!(!prompt_ended(&agent, 1000).await);
        let (_fake, _asked) = systemd(&daemon, false).await;
        assert!(!prompt_ended(&agent, 1000).await);
        assert!(prompt_ended(&agent, 1001).await);
        assert!(!prompt_ended(&agent, 1002).await);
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
            assert!(matches!(started, Err(PromptUnitError::NotAPerson)));
            let stopped = stop_prompt(&agent, uid).await;
            assert!(matches!(stopped, Err(PromptUnitError::NotAPerson)));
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
fn the_agent_profile_allows_the_prompts_calls_to_systemd_and_no_other() {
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
                  interface=org.freedesktop.systemd1.Manager member={StartUnit,StopUnit,GetUnit,GetUnitByPID,GetUnitByPIDFD} \
                  peer=(name=org.freedesktop.systemd1),";
    let normal = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(normal.contains(wanted), "{normal}");
    // That rule is the only mention of systemd's bus name or objects in the profile.
    let others = normal.replace(wanted, "");
    assert!(!others.contains("org.freedesktop.systemd1"), "{others}");
    assert!(!others.contains("/org/freedesktop/systemd1"), "{others}");
}

#[test]
fn the_agent_starts_only_the_bridge_socket_of_the_persons_uid() {
    let daemon = Daemon::start();
    run(async {
        let (_fake, asked) = systemd(&daemon, false).await;
        let agent = connect(&daemon).await;
        start_bridge(&agent, 1000).await.expect("started");
        for uid in [0, 999] {
            let refused = start_bridge(&agent, uid).await;
            assert!(matches!(refused, Err(PromptUnitError::NotAPerson)));
        }
        assert_eq!(
            *asked.lock().unwrap(),
            [(
                "StartUnit",
                "linuxhello-kpxc-bridge@1000.socket".to_string(),
                "replace".to_string()
            )]
        );
    });
}

#[test]
fn a_bridge_systemd_does_not_start_is_not_asked() {
    use linuxhello_kpxc_bridge::client::{socket_of, ClientError};
    use linuxhello_kpxc_bridge::wire::{Operation, Request};
    let daemon = Daemon::start();
    let directory = tempfile::tempdir().unwrap();
    // Something listens where the socket would be: it must never be sent the password.
    let trap = std::os::unix::net::UnixListener::bind(socket_of(directory.path(), 1000)).unwrap();
    trap.set_nonblocking(true).unwrap();
    run(async {
        let (_fake, _asked) = systemd(&daemon, true).await;
        let bridge = SystemdBridge::new(connect(&daemon).await, directory.path());
        let request = Request {
            password: zeroize::Zeroizing::new("a password".into()),
            operation: Operation::SetUp,
        };
        let answer = std::thread::spawn(move || bridge.ask(1000, &request)).join();
        assert_eq!(answer.unwrap(), Err(ClientError::Failed));
        assert!(trap.accept().is_err(), "nobody connected");
    });
}
