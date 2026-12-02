//! The face helper: runs Howdy's face check for the Agent, outside the Agent's own process, unit
//! and AppArmor profile (ADR-0023, amendment of 2026-12-01; #272, review finding R-08).
//!
//! In plain words: Howdy, the program that recognises a face with an infrared camera, is a Python
//! program with no bus interface. Until now the Agent started it as a child, and the child had
//! everything the Agent has: the Agent's account, its state directory with every user's PIN record,
//! the TPM provider's socket and the system bus. Howdy reads pictures from a camera before anyone
//! has signed in, so a flaw in it would have reached all of that. Now systemd starts this helper in
//! a unit of its own for every face check, and the helper starts Howdy. The unit has the camera and
//! nothing of the Agent's.
//!
//! How one check goes. The Agent connects to the socket `/run/linuxhello-face/face.sock`, which
//! only the Agent's group may use. systemd accepts the connection and starts one instance of
//! `linuxhello-face@.service` with the connection as its standard input and output. The Agent sends
//! the account name of the person signing in and a newline. The helper checks that it is an account
//! name and nothing else, runs Howdy's compare script for it, and answers with one byte: Howdy's
//! exit code, or [`NOT_RUN`] when Howdy could not be run or was ended by a signal. When the Agent
//! hangs up before the answer (the sign-in ended another way), the helper ends Howdy at once, so the
//! camera is not held for nobody.
//!
//! What the helper refuses: a name that is not sent within [`NAME_LIMIT`], longer than [`MAX_NAME`]
//! bytes, or with a character that cannot be in an account name (`valid_name`); anything sent after
//! the name. Howdy is run with a fixed command line, an empty environment and no input or output,
//! and Python is started with `-E -s`, so it reads no `PYTHON*` environment variable and no package
//! from the user's directory. It is not started isolated (`-I`): that would also drop the script's
//! own directory from the import path, and Howdy's compare script imports its sibling modules
//! (`snapshot`, `recorders.video_capture`) from there. That directory is root's.
//!
//! C4 container: `faceHelper` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// The longest account name accepted, in bytes: the limit of `useradd`.
pub const MAX_NAME: usize = 32;

/// How long the Agent has to send the name, from the moment the helper starts reading.
pub const NAME_LIMIT: Duration = Duration::from_secs(2);

/// The longest Howdy may run, whatever its own timeout says. The unit stops the helper soon after
/// this too (`RuntimeMaxSec=`).
pub const CHILD_LIMIT: Duration = Duration::from_secs(60);

/// The answer when Howdy could not be run, ran too long or was ended by a signal. The Agent reads
/// it, like every code it does not know, as "the face method is unavailable".
pub const NOT_RUN: u8 = 255;

/// How often a running Howdy, and the Agent's end of the connection, are looked at.
const POLL: Duration = Duration::from_millis(50);

/// How long Howdy gets to end after it was killed.
const REAP_LIMIT: Duration = Duration::from_secs(2);

/// The interpreter that runs Howdy's compare script.
const PYTHON: &str = "/usr/bin/python3";

/// Howdy's compare script, the program its own PAM module runs.
pub const COMPARE_SCRIPT: &str = "/lib/security/howdy/compare.py";

/// The program that checks a face: what to run for an account name.
pub struct Howdy {
    /// The program.
    program: PathBuf,
    /// The arguments before the account name.
    arguments: Vec<String>,
    /// The file whose absence means that Howdy is not installed: the compare script.
    presence: PathBuf,
}

impl Howdy {
    /// Howdy's own compare script: `/usr/bin/python3 -E -s /lib/security/howdy/compare.py <name>`.
    pub fn installed() -> Self {
        Self {
            program: PathBuf::from(PYTHON),
            arguments: vec![
                "-E".to_string(),
                "-s".to_string(),
                COMPARE_SCRIPT.to_string(),
            ],
            presence: PathBuf::from(COMPARE_SCRIPT),
        }
    }

    /// Another program with `arguments` before the name, present when `presence` exists; for
    /// tests.
    pub fn with_command(
        program: impl Into<PathBuf>,
        arguments: Vec<String>,
        presence: impl Into<PathBuf>,
    ) -> Self {
        Self {
            program: program.into(),
            arguments,
            presence: presence.into(),
        }
    }

    /// Starts the check for `name`, with an empty environment but for a fixed `PATH`, and no input
    /// or output.
    fn start(&self, name: &str) -> std::io::Result<Child> {
        Command::new(&self.program)
            .args(&self.arguments)
            .arg(name)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }
}

/// How one connection ended, for the journal and the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The helper answered with this byte.
    Answered(u8),
    /// No account name came, or it was not one; nothing was run and nothing answered.
    Refused,
    /// The Agent hung up, or sent more, while Howdy ran; Howdy was ended and nothing answered.
    AgentLeft,
}

/// Whether `name` can be an account name: 1 to [`MAX_NAME`] bytes, a lower-case letter or `_`
/// first, then lower-case letters, digits, `_`, `-` and `.`, and at most one `$` at the end (the
/// rule of Debian's and Ubuntu's `adduser`, with the dot that `useradd` accepts too). A name can
/// therefore never start with `-` and be read as an option, nor hold a path, a space or a control
/// character (`only_an_account_name_is_accepted`).
pub fn valid_name(name: &[u8]) -> bool {
    let body = name.strip_suffix(b"$").unwrap_or(name);
    !body.is_empty()
        && name.len() <= MAX_NAME
        && matches!(body[0], b'a'..=b'z' | b'_')
        && body
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
}

/// Reads the account name: bytes up to a newline, within [`NAME_LIMIT`] in all. `None` for no
/// newline in time, more than [`MAX_NAME`] bytes before it, or a name that is not one.
fn read_name(stream: &mut UnixStream) -> Option<String> {
    let until = Instant::now() + NAME_LIMIT;
    let mut name = Vec::with_capacity(MAX_NAME);
    let mut byte = [0_u8; 1];
    loop {
        let left = until.checked_duration_since(Instant::now())?;
        stream
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) if name.len() < MAX_NAME => name.push(byte[0]),
            Ok(_) => return None,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    if !valid_name(&name) {
        return None;
    }
    String::from_utf8(name).ok()
}

/// Whether the Agent is still waiting: its end is open and it has sent nothing more. Data after the
/// name is not part of the protocol, so it counts as gone too.
fn agent_waits(stream: &mut UnixStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0_u8; 1];
    let waits = matches!(stream.read(&mut byte), Err(e) if e.kind() == ErrorKind::WouldBlock);
    let _ = stream.set_nonblocking(false);
    waits
}

/// The byte that answers an ended Howdy: its exit code, or [`NOT_RUN`] for a signal.
fn answer_of(status: ExitStatus) -> u8 {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(NOT_RUN)
}

/// Serves one connection from the Agent: reads the name, runs `howdy` for it and answers with one
/// byte. Ends Howdy when the Agent leaves or after [`CHILD_LIMIT`]; never leaves it running.
pub fn serve(stream: &mut UnixStream, howdy: &Howdy) -> Outcome {
    let Some(name) = read_name(stream) else {
        return Outcome::Refused;
    };
    let answer = if howdy.presence.exists() {
        match howdy.start(&name) {
            Ok(mut child) => match watch(&mut child, stream) {
                Some(answer) => answer,
                None => return Outcome::AgentLeft,
            },
            Err(_) => NOT_RUN,
        }
    } else {
        NOT_RUN
    };
    let _ = stream.write_all(&[answer]);
    Outcome::Answered(answer)
}

/// Waits for Howdy to end, and returns its answer; `None`, with Howdy ended, when the Agent left
/// first. Howdy that runs past [`CHILD_LIMIT`] or cannot be waited for is ended and is [`NOT_RUN`].
fn watch(child: &mut Child, stream: &mut UnixStream) -> Option<u8> {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(answer_of(status)),
            Ok(None) => {}
            Err(_) => {
                stop(child);
                return Some(NOT_RUN);
            }
        }
        if !agent_waits(stream) {
            stop(child);
            return None;
        }
        if started.elapsed() >= CHILD_LIMIT {
            stop(child);
            return Some(NOT_RUN);
        }
        std::thread::sleep(POLL);
    }
}

/// Ends Howdy and collects it, so that no zombie is left; gives up waiting after a moment.
fn stop(child: &mut Child) {
    let _ = child.kill();
    let until = Instant::now() + REAP_LIMIT;
    while Instant::now() < until {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests;
