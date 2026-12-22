//! The Agent asks systemd which unit a caller is in, and takes the caller for its prompt window only
//! when that is the unit it started (ADR-0034, amendment of 2026-12-22; P-67, P-72). The bus is a
//! real private `dbus-daemon`, systemd is a fake on it, and the caller's credentials are made up,
//! because a test cannot run under the prompt's AppArmor profile. Needs the `dbus-daemon` binary.

mod common;

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{connect, run, Daemon};
use linuxhello_agent::bus::systemd::{prompt_peer, prompt_peer_of};
use linuxhello_agent::promptpeer::PromptPeer;
use zbus::connection::Builder;
use zbus::fdo::{self, ConnectionCredentials};
use zbus::OwnedObjectPath;

const OWN: &str = "/org/freedesktop/systemd1/unit/linuxhello_2dprompt_401000_2eservice";
const OTHER: &str = "/org/freedesktop/systemd1/unit/session_2d2_2escope";
const LABEL: &[u8] = b"linuxhello-prompt (enforce)\0";

/// What the fake systemd was asked: a process number, or the inode of the file handed over.
#[derive(Debug, PartialEq, Eq)]
enum Question {
    Number(u32),
    Handle(u64),
}

/// How the fake systemd answers.
#[derive(Clone, Copy)]
enum Says {
    Unit(&'static str),
    Error,
    Nothing,
}

struct Manager {
    asked: Arc<Mutex<Vec<Question>>>,
    number: Says,
    handle: Says,
}

impl Manager {
    async fn answer(&self, question: Question, says: Says) -> fdo::Result<OwnedObjectPath> {
        self.asked.lock().unwrap().push(question);
        match says {
            Says::Unit(path) => Ok(OwnedObjectPath::try_from(path).expect("a valid path")),
            Says::Error => Err(fdo::Error::Failed("no unit for this process".into())),
            Says::Nothing => std::future::pending().await,
        }
    }
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    #[zbus(name = "GetUnitByPID")]
    async fn by_pid(&self, pid: u32) -> fdo::Result<OwnedObjectPath> {
        self.answer(Question::Number(pid), self.number).await
    }

    #[zbus(name = "GetUnitByPIDFD")]
    async fn by_pidfd(
        &self,
        pidfd: zbus::OwnedFd,
    ) -> fdo::Result<(OwnedObjectPath, String, Vec<u8>)> {
        let file = std::fs::File::from(OwnedFd::from(pidfd));
        let inode = file.metadata().expect("the handle").ino();
        let unit = self.answer(Question::Handle(inode), self.handle).await?;
        Ok((unit, "a name the Agent does not use".into(), vec![0; 16]))
    }
}

/// Asks about a caller with `credentials`, of a systemd that gives these answers.
fn ask(
    credentials: &ConnectionCredentials,
    number: Says,
    handle: Says,
    waiting: &[u32],
) -> (PromptPeer, Vec<Question>) {
    let daemon = Daemon::start();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let manager = Manager {
        asked: asked.clone(),
        number,
        handle,
    };
    let peer = run(async {
        let _systemd = Builder::address(daemon.address.as_str())
            .serve_at("/org/freedesktop/systemd1", manager)
            .name("org.freedesktop.systemd1")
            .build()
            .await
            .expect("the fake systemd");
        let agent = connect(&daemon).await;
        let waiting: BTreeSet<u32> = waiting.iter().copied().collect();
        prompt_peer_of(&agent, credentials, &waiting).await
    });
    let asked = std::mem::take(&mut *asked.lock().unwrap());
    (peer, asked)
}

/// The prompt of user 1000 as a bus without `ProcessFD` describes it.
fn by_number() -> ConnectionCredentials {
    ConnectionCredentials::default()
        .set_unix_user_id(1000)
        .set_process_id(4321)
        .set_linux_security_label(LABEL.to_vec())
}

/// The same with a handle, and the inode by which the fake recognises it.
fn by_handle() -> (ConnectionCredentials, u64) {
    let file = tempfile::tempfile().expect("a file");
    let inode = file.metadata().expect("its metadata").ino();
    let fd = zbus::OwnedFd::from(OwnedFd::from(file));
    (by_number().set_process_fd(fd), inode)
}

#[test]
fn a_click_counts_only_from_a_process_the_bus_pinned() {
    let (peer, asked) = ask(&by_number(), Says::Unit(OWN), Says::Unit(OWN), &[1000]);
    assert_eq!(peer, PromptPeer::Unpinned);
    assert!(!peer.click_may_count());
    assert_eq!(asked, [Question::Number(4321)]);

    let (credentials, inode) = by_handle();
    let (peer, asked) = ask(&credentials, Says::Unit(OWN), Says::Unit(OWN), &[1000]);
    assert_eq!(peer, PromptPeer::Pinned);
    assert!(peer.click_may_count());
    assert_eq!(asked, [Question::Handle(inode)]);
}

#[test]
fn a_handle_that_systemd_cannot_place_never_falls_back_to_the_number() {
    for says in [Says::Error, Says::Unit(OTHER)] {
        let (credentials, inode) = by_handle();
        let (peer, asked) = ask(&credentials, Says::Unit(OWN), says, &[1000]);
        assert_eq!(peer, PromptPeer::Refused);
        assert_eq!(asked, [Question::Handle(inode)]);
    }
}

#[test]
fn a_caller_systemd_cannot_place_is_refused() {
    for says in [Says::Error, Says::Unit(OTHER)] {
        let (peer, _) = ask(&by_number(), says, Says::Unit(OWN), &[1000]);
        assert_eq!(peer, PromptPeer::Refused);
    }
    let start = Instant::now();
    let (peer, _) = ask(&by_number(), Says::Nothing, Says::Unit(OWN), &[1000]);
    assert_eq!(peer, PromptPeer::Refused);
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_caller_with_a_missing_or_wrong_fact_is_refused() {
    let own = Says::Unit(OWN);
    let no_uid = ConnectionCredentials::default()
        .set_process_id(4321)
        .set_linux_security_label(LABEL.to_vec());
    let no_process = ConnectionCredentials::default()
        .set_unix_user_id(1000)
        .set_linux_security_label(LABEL.to_vec());
    let no_label = ConnectionCredentials::default()
        .set_unix_user_id(1000)
        .set_process_id(4321);
    let complain = by_number().set_linux_security_label(b"linuxhello-prompt (complain)".to_vec());
    let other_user = by_number().set_unix_user_id(1001);
    let callers = [no_uid, no_process, no_label, complain, other_user];
    for (case, credentials) in callers.iter().enumerate() {
        let (peer, _) = ask(credentials, own, own, &[1000, 1001]);
        assert_eq!(
            peer,
            PromptPeer::Refused,
            "caller number {case} of the list"
        );
    }
    // The right window, but no request is waiting for its user.
    let (peer, _) = ask(&by_number(), own, own, &[]);
    assert_eq!(peer, PromptPeer::Refused);
}

#[test]
fn a_live_caller_outside_the_prompts_profile_is_refused() {
    let daemon = Daemon::start();
    run(async {
        let agent = connect(&daemon).await;
        let caller = connect(&daemon).await;
        let name = caller.unique_name().expect("a unique name");
        let peer = prompt_peer(&agent, name, &BTreeSet::from([common::my_uid()])).await;
        assert_eq!(peer, PromptPeer::Refused);
    });
}
