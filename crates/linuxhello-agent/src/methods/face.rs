//! The face method: the Agent asks the face helper, which runs Howdy in a unit of its own (ADR-0023,
//! amendment 2026-11-19, second part, and amendment 2026-12-01; #272, review finding R-08).
//!
//! In plain words: Howdy is a separate program with no bus interface that checks a face with the
//! camera. To check a face the Agent connects to the face helper's socket,
//! `/run/linuxhello-face/face.sock`, and sends `check`, a space and the account name of the person
//! signing in. systemd starts the helper for that connection in `linuxhello-face@.service`, under an
//! AppArmor profile of its own; the helper runs Howdy and answers with one byte, Howdy's exit code. The Agent never
//! starts Howdy itself, so Howdy never has the Agent's account, state directory, TPM socket or bus
//! connection. If the orchestrator says stop, the Agent hangs up, and the helper ends Howdy.
//!
//! | Answer (Howdy's exit code) | Meaning here |
//! | :-- | :-- |
//! | 0 | success |
//! | 10 | the user has no face model: the method is unavailable |
//! | 11 | no match before Howdy's own timeout: failure, reason `not-recognised` |
//! | 12 | aborted: the method ends cancelled |
//! | anything else (255: Howdy could not run, or was ended by a signal), no answer, no helper | unavailable |
//!
//! These are the codes of Howdy's PAM wrapper at the time of writing; the tests pin them, and they
//! must be checked against the installed version.
//!
//! C4 component: `methodOrch` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use linuxhello_dbus::{AuthMethod, PromptReason};

use crate::orchestrator::{Cancel, Method, MethodEnd};

/// The face helper's socket, made by `linuxhello-face.socket`.
pub const SOCKET: &str = "/run/linuxhello-face/face.sock";

/// How long the Agent waits for each answer before it looks at the cancel flag again.
const POLL: Duration = Duration::from_millis(50);

/// The longest the Agent waits for an answer. The helper gives Howdy at most 60 seconds; this is a
/// little more, so that the helper's own answer comes first.
const ANSWER_LIMIT: Duration = Duration::from_secs(65);

/// The face method for one user.
pub struct FaceMethod {
    /// The account name the face is checked for.
    username: String,
    /// The face helper's socket.
    socket: PathBuf,
}

impl FaceMethod {
    /// The method for the account `username`, through the installed face helper.
    pub fn new(username: &str) -> Self {
        Self::with_socket(username, SOCKET)
    }

    /// The same method through the helper at `socket`; for tests.
    #[must_use]
    pub fn with_socket(username: &str, socket: impl Into<PathBuf>) -> Self {
        Self {
            username: username.to_string(),
            socket: socket.into(),
        }
    }

    /// Asks the helper and waits for its one-byte answer. `None` when the helper cannot be reached,
    /// closes without an answer or takes longer than [`ANSWER_LIMIT`]; `Some(None)` when the
    /// orchestrator cancelled first, after hanging up.
    fn ask(&self, cancel: &Cancel) -> Option<Option<u8>> {
        let mut stream = UnixStream::connect(&self.socket).ok()?;
        stream
            .write_all(format!("check {}\n", self.username).as_bytes())
            .ok()?;
        stream.set_read_timeout(Some(POLL)).ok()?;
        let started = Instant::now();
        let mut answer = [0_u8; 1];
        loop {
            match stream.read(&mut answer) {
                Ok(1) => return Some(Some(answer[0])),
                Ok(_) => return None,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
            if cancel.is_cancelled() {
                // Hanging up is what tells the helper to end Howdy.
                let _ = stream.shutdown(Shutdown::Both);
                return Some(None);
            }
            if started.elapsed() >= ANSWER_LIMIT {
                return None;
            }
        }
    }
}

impl Method for FaceMethod {
    fn kind(&self) -> AuthMethod {
        AuthMethod::Face
    }

    fn available(&self) -> bool {
        self.socket.exists()
    }

    fn run(&mut self, cancel: &Cancel) -> MethodEnd {
        match self.ask(cancel) {
            Some(Some(code)) => {
                // For the journal: Howdy's exit code as the helper reported it.
                eprintln!("linuxhello-agent: face: the face helper answered {code}");
                end_of(code)
            }
            Some(None) => MethodEnd::Cancelled,
            None => {
                eprintln!("linuxhello-agent: face: the face helper gave no answer");
                MethodEnd::Unavailable
            }
        }
    }
}

/// What an answer of the helper, Howdy's exit code, means.
fn end_of(code: u8) -> MethodEnd {
    match code {
        0 => MethodEnd::Success,
        11 => MethodEnd::Failure(PromptReason::NotRecognised),
        12 => MethodEnd::Cancelled,
        _ => MethodEnd::Unavailable,
    }
}

#[cfg(test)]
mod tests;
