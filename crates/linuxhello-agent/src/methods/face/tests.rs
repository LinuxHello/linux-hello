//! Tests of the face method against a stand-in for the face helper: a socket on a thread that reads
//! the name and answers as told.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use linuxhello_dbus::PromptReason;

use super::*;

/// What the stand-in does after it read the name.
#[derive(Clone, Copy)]
enum Reply {
    /// Answers with this byte.
    Byte(u8),
    /// Closes without an answer.
    Nothing,
    /// Waits until the Agent hangs up, and reports when it did.
    Wait,
}

/// A stand-in helper for one connection; returns its socket and a channel that gets the name it
/// read and, for [`Reply::Wait`], the moment the Agent hung up.
fn helper(
    reply: Reply,
) -> (
    tempfile::TempDir,
    PathBuf,
    mpsc::Receiver<(String, Instant)>,
) {
    let dir = crate::private_tempdir();
    let socket = dir.path().join("face.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut name = String::new();
        reader.read_line(&mut name).unwrap();
        let mut stream = stream;
        match reply {
            Reply::Byte(byte) => {
                stream.write_all(&[byte]).unwrap();
            }
            Reply::Nothing => {}
            Reply::Wait => {
                let mut rest = String::new();
                let _ = reader.read_line(&mut rest);
            }
        }
        let _ = tell.send((name, Instant::now()));
    });
    (dir, socket, told)
}

#[test]
fn howdys_exit_codes_are_mapped() {
    for (code, expected) in [
        (0, MethodEnd::Success),
        (10, MethodEnd::Unavailable),
        (11, MethodEnd::Failure(PromptReason::NotRecognised)),
        (12, MethodEnd::Cancelled),
        (1, MethodEnd::Unavailable),
        (13, MethodEnd::Unavailable),
        (22, MethodEnd::Unavailable),
        (255, MethodEnd::Unavailable),
    ] {
        let (_dir, socket, _) = helper(Reply::Byte(code));
        let mut method = FaceMethod::with_socket("anna", &socket);
        assert_eq!(method.run(&Cancel::default()), expected, "answer {code}");
    }
}

#[test]
fn the_helper_is_asked_to_check_the_account_name_and_nothing_else() {
    let (_dir, socket, told) = helper(Reply::Byte(0));
    let mut method = FaceMethod::with_socket("anna", &socket);
    assert_eq!(method.run(&Cancel::default()), MethodEnd::Success);
    assert_eq!(told.recv().unwrap().0, "check anna\n");
    // With an infrared camera asked for, the line ends with ` ir`.
    let (_dir, socket, told) = helper(Reply::Byte(0));
    let mut method = FaceMethod::with_socket("anna", &socket).infrared(true);
    assert_eq!(method.run(&Cancel::default()), MethodEnd::Success);
    assert_eq!(told.recv().unwrap().0, "check anna ir\n");
}

#[test]
fn the_policy_asks_for_infrared_unless_it_says_otherwise() {
    use crate::policy::load::{load, Policy};
    let dir = crate::private_tempdir();
    let admin = dir.path().join("policy.d");
    std::fs::create_dir(&admin).unwrap();
    let uid = rustix::process::getuid().as_raw();
    let policy_with = |text: Option<&str>| -> Policy {
        let file = admin.join("10-test.toml");
        match text {
            Some(text) => std::fs::write(&file, text).unwrap(),
            None => {
                let _ = std::fs::remove_file(&file);
            }
        }
        load(&admin, &dir.path().join("none.toml"), uid)
    };
    // The default: on.
    assert!(infrared_required(&policy_with(None)));
    assert!(infrared_required(&policy_with(Some(
        "[methods]\nface_requires_ir = true\n"
    ))));
    // An administrator can turn it off.
    assert!(!infrared_required(&policy_with(Some(
        "[methods]\nface_requires_ir = false\n"
    ))));
    // A policy that cannot be read fails closed: on.
    assert!(infrared_required(&policy_with(Some("[methods\n"))));
}

#[test]
fn a_helper_that_closes_without_an_answer_or_is_not_there_is_unavailable() {
    let (_dir, socket, _) = helper(Reply::Nothing);
    let mut method = FaceMethod::with_socket("anna", &socket);
    assert_eq!(method.run(&Cancel::default()), MethodEnd::Unavailable);
    let dir = crate::private_tempdir();
    let mut absent = FaceMethod::with_socket("anna", dir.path().join("face.sock"));
    assert!(!absent.available());
    assert_eq!(absent.run(&Cancel::default()), MethodEnd::Unavailable);
}

#[test]
fn the_method_is_available_only_when_the_helpers_socket_is_there() {
    let (_dir, socket, _) = helper(Reply::Byte(0));
    assert!(FaceMethod::with_socket("anna", &socket).available());
    let real = FaceMethod::new("anna", true);
    assert!(real.infrared);
    assert_eq!(
        real.socket,
        std::path::Path::new("/run/linuxhello-face/face.sock")
    );
    assert_eq!(real.username, "anna");
}

#[test]
fn cancelling_hangs_up_on_the_helper_at_once() {
    let (_dir, socket, told) = helper(Reply::Wait);
    let mut method = FaceMethod::with_socket("anna", &socket);
    let cancel = Cancel::default();
    let flag = cancel.clone();
    let handle = std::thread::spawn(move || method.run(&flag));
    std::thread::sleep(Duration::from_millis(300));
    let cancelled = Instant::now();
    cancel.cancel();
    assert_eq!(handle.join().unwrap(), MethodEnd::Cancelled);
    // The helper sees the hang-up, which is what makes it end Howdy.
    let (_, hung_up) = told.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(
        hung_up.duration_since(cancelled) < Duration::from_secs(1),
        "{:?}",
        hung_up.duration_since(cancelled)
    );
}
