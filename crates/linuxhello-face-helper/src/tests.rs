//! Tests of the face helper on stand-ins for Howdy: shell scripts, over a socket pair that plays the
//! connection systemd passes.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::*;

/// A Howdy that runs `/bin/sh -c script <name>`; the name is `$0` in the script.
fn sh(script: &str) -> Howdy {
    Howdy::with_command("/bin/sh", vec!["-c".into(), script.into()], "/bin/sh")
}

/// The helper serving one connection on a thread; returns the Agent's end and the helper's outcome.
fn helper(howdy: Howdy) -> (UnixStream, JoinHandle<Outcome>) {
    let (agent, mut own) = UnixStream::pair().unwrap();
    let handle = std::thread::spawn(move || serve(&mut own, &howdy));
    (agent, handle)
}

/// What the helper answers to `sent`: the bytes it wrote before closing, and its outcome.
fn exchange(howdy: Howdy, sent: &[u8]) -> (Vec<u8>, Outcome) {
    let (mut agent, handle) = helper(howdy);
    agent.write_all(sent).unwrap();
    let outcome = handle.join().unwrap();
    agent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut answer = Vec::new();
    let _ = agent.read_to_end(&mut answer);
    (answer, outcome)
}

#[test]
fn howdys_exit_code_is_the_one_byte_answer() {
    for code in [0_u8, 10, 11, 12, 1, 254] {
        let (answer, outcome) = exchange(sh(&format!("exit {code}")), b"anna\n");
        assert_eq!(answer, [code], "exit {code}");
        assert_eq!(outcome, Outcome::Answered(code));
    }
}

#[test]
fn a_howdy_ended_by_a_signal_or_that_cannot_start_is_not_run() {
    let (answer, _) = exchange(sh("kill -9 $$"), b"anna\n");
    assert_eq!(answer, [NOT_RUN]);
    let missing = Howdy::with_command("/nonexistent/python3", vec![], "/bin/sh");
    assert_eq!(exchange(missing, b"anna\n").0, [NOT_RUN]);
    // And when Howdy is not installed, nothing is started.
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let absent = Howdy::with_command(
        "/bin/sh",
        vec!["-c".into(), format!("touch {}", marker.display())],
        dir.path().join("compare.py"),
    );
    assert_eq!(exchange(absent, b"anna\n").0, [NOT_RUN]);
    assert!(!marker.exists());
}

#[test]
fn howdy_is_asked_about_the_name_sent_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("seen");
    // Records its name, its environment and whether standard input is empty.
    let script = format!(
        "{{ echo \"name=$0\"; env; test -z \"$(cat)\" && echo stdin-empty; pwd; }} > {}",
        out.display()
    );
    assert_eq!(exchange(sh(&script), b"anna\n").0, [0]);
    let seen = std::fs::read_to_string(&out).unwrap();
    assert!(seen.contains("name=anna\n"), "{seen}");
    assert!(seen.contains("stdin-empty"), "{seen}");
    assert!(seen.contains("PATH=/usr/bin:/bin"), "{seen}");
    assert!(seen.ends_with("/\n"), "the working directory is /: {seen}");
    for variable in ["HOME=", "USER=", "PYTHONPATH=", "LD_PRELOAD="] {
        assert!(!seen.contains(variable), "{variable} reached Howdy: {seen}");
    }
}

#[test]
fn the_real_command_is_a_python_without_environment_or_user_packages_running_howdys_compare_script()
{
    let howdy = Howdy::installed();
    assert_eq!(howdy.program, std::path::Path::new("/usr/bin/python3"));
    assert_eq!(
        howdy.arguments,
        [
            "-E".to_string(),
            "-s".to_string(),
            "/lib/security/howdy/compare.py".to_string()
        ]
    );
    assert_eq!(howdy.presence, std::path::Path::new(COMPARE_SCRIPT));
}

#[test]
fn only_an_account_name_is_accepted() {
    for name in [
        "anna",
        "_x",
        "a",
        "user-1",
        "b.c",
        "host$",
        &"a".repeat(MAX_NAME),
    ] {
        assert!(valid_name(name.as_bytes()), "{name:?}");
    }
    for name in [
        "",
        "$",
        "-anna",
        "--help",
        "1anna",
        "Anna",
        "an na",
        "../root",
        "a/b",
        "anna\0",
        "an\tna",
        "a$b",
        "a$$",
        "ä",
        &"a".repeat(MAX_NAME + 1),
    ] {
        assert!(!valid_name(name.as_bytes()), "{name:?}");
    }
}

#[test]
fn a_name_that_is_not_one_runs_nothing_and_gets_no_answer() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let script = format!("touch {}", marker.display());
    for sent in [
        &b"--help\n"[..],
        b"../root\n",
        b"anna",
        b"",
        b"\n",
        &[b'a'; MAX_NAME + 1],
    ] {
        let (answer, outcome) = exchange(sh(&script), sent);
        assert_eq!(outcome, Outcome::Refused, "{sent:?}");
        assert!(answer.is_empty(), "{sent:?}");
    }
    assert!(!marker.exists(), "Howdy ran for a name that is not one");
}

#[test]
fn a_name_that_does_not_come_in_time_is_refused() {
    let (agent, handle) = helper(sh("exit 0"));
    let started = Instant::now();
    assert_eq!(handle.join().unwrap(), Outcome::Refused);
    let waited = started.elapsed();
    assert!(
        waited >= NAME_LIMIT - Duration::from_millis(100),
        "{waited:?}"
    );
    assert!(waited < NAME_LIMIT + Duration::from_secs(1), "{waited:?}");
    drop(agent);
}

/// A Howdy that touches `marker` every 50 ms for as long as it lives.
fn long_running(marker: &std::path::Path) -> Howdy {
    sh(&format!(
        "while true; do touch {}; sleep 0.05; done",
        marker.display()
    ))
}

#[test]
fn when_the_agent_hangs_up_howdy_is_ended_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("still-running");
    let (mut agent, handle) = helper(long_running(&marker));
    agent.write_all(b"anna\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(marker.exists(), "Howdy was running");
    let started = Instant::now();
    drop(agent);
    assert_eq!(handle.join().unwrap(), Outcome::AgentLeft);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    // Howdy is gone: the marker stops being touched.
    std::fs::remove_file(&marker).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(!marker.exists(), "Howdy still ran after the Agent left");
}

#[test]
fn bytes_after_the_name_end_howdy_too() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("still-running");
    let (mut agent, handle) = helper(long_running(&marker));
    agent.write_all(b"anna\n").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    agent.write_all(b"bob\n").unwrap();
    assert_eq!(handle.join().unwrap(), Outcome::AgentLeft);
    std::fs::remove_file(&marker).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !marker.exists(),
        "Howdy still ran after the protocol was broken"
    );
}
