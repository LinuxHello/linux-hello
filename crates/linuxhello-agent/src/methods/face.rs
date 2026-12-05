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
//! Only an infrared camera (#141). When the policy setting `methods.face_requires_ir` is on, which
//! it is unless an administrator or the user turned it off, the Agent ends the line with ` ir`. The
//! helper then asks Howdy's camera for its picture formats, and when the camera offers no greyscale
//! format, the kind an infrared camera delivers, it answers 22 and does not start Howdy. For a
//! sign-in that makes the face method unavailable; for the settings page's test and recording it is
//! a failure with the reason `not-infrared` ([`infrared_required`]).
//!
//! The settings page's face calls (ADR-0027, point 3; #315) go through the same helper with
//! [`FaceHelper`]: `has` and `check` on the same socket, and `add` and `clear` on the helper's
//! second socket, `/run/linuxhello-face/enrol.sock`, whose unit alone may write Howdy's face models
//! (ADR-0023, amendment of 2026-12-02).
//!
//! C4 component: `methodOrch` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_io::{Async, Timer};
use futures_lite::{AsyncReadExt, AsyncWriteExt, FutureExt};
use linuxhello_dbus::{AuthMethod, PromptReason, PromptResult};

use crate::orchestrator::{Cancel, Method, MethodEnd};
use crate::policy::load::Policy;
use crate::state::Outcome;

/// The face helper's socket, made by `linuxhello-face.socket`.
pub const SOCKET: &str = "/run/linuxhello-face/face.sock";

/// The face helper's recording socket, made by `linuxhello-face-enrol.socket`.
pub const ENROL_SOCKET: &str = "/run/linuxhello-face/enrol.sock";

/// How long `has` and `clear` may take, the helper's start by systemd included.
const QUICK_LIMIT: Duration = Duration::from_secs(10);

/// How long the Agent waits for each answer before it looks at the cancel flag again.
const POLL: Duration = Duration::from_millis(50);

/// The longest the Agent waits for an answer. The helper gives Howdy at most 60 seconds; this is a
/// little more, so that the helper's own answer comes first.
const ANSWER_LIMIT: Duration = Duration::from_secs(65);

/// Whether `policy` lets only an infrared camera count for the face: `methods.face_requires_ir`,
/// true when it is not set, and true when the policy could not be read (fail closed,
/// `the_policy_asks_for_infrared_unless_it_says_otherwise`).
pub fn infrared_required(policy: &Policy) -> bool {
    match policy {
        Policy::Effective(effective) => effective
            .layer
            .methods
            .as_ref()
            .and_then(|methods| methods.face_requires_ir)
            .unwrap_or(true),
        Policy::PinOnly(_) => true,
    }
}

/// The request line for `verb` and `name`: ` ir` at the end when only an infrared camera may count.
fn line_of(verb: &str, name: &str, infrared: bool) -> String {
    let ir = if infrared { " ir" } else { "" };
    format!("{verb} {name}{ir}\n")
}

/// The face method for one user.
pub struct FaceMethod {
    /// The account name the face is checked for.
    username: String,
    /// The face helper's socket.
    socket: PathBuf,
    /// Whether only an infrared camera may count.
    infrared: bool,
}

impl FaceMethod {
    /// The method for the account `username`, through the installed face helper; `infrared` when
    /// the user's policy lets only an infrared camera count ([`infrared_required`]).
    pub fn new(username: &str, infrared: bool) -> Self {
        Self::with_socket(username, SOCKET).infrared(infrared)
    }

    /// The same method through the helper at `socket`, with any camera; for tests.
    #[must_use]
    pub fn with_socket(username: &str, socket: impl Into<PathBuf>) -> Self {
        Self {
            username: username.to_string(),
            socket: socket.into(),
            infrared: false,
        }
    }

    /// The same method, asking for an infrared camera when `infrared`.
    #[must_use]
    pub const fn infrared(mut self, infrared: bool) -> Self {
        self.infrared = infrared;
        self
    }
}

/// Asks the helper at `socket` to send `line` and waits for its one-byte answer. `None`
/// when the helper cannot be reached, closes without an answer or takes longer than
/// [`ANSWER_LIMIT`]; `Some(None)` when `cancel` was set first, after hanging up, which is what
/// tells the helper to end Howdy.
fn ask(socket: &Path, line: &str, cancel: &Cancel) -> Option<Option<u8>> {
    let mut stream = UnixStream::connect(socket).ok()?;
    stream.write_all(line.as_bytes()).ok()?;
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
            let _ = stream.shutdown(Shutdown::Both);
            return Some(None);
        }
        if started.elapsed() >= ANSWER_LIMIT {
            return None;
        }
    }
}

/// Asks the helper at `socket` to do `verb` for `name`, without blocking the bus thread, and
/// returns its one-byte answer; `None` when it cannot be reached, closes without an answer or takes
/// longer than [`QUICK_LIMIT`]. For `has` and `clear`, which run no camera.
async fn ask_quickly(socket: &Path, verb: &str, name: &str) -> Option<u8> {
    let exchange = async {
        let mut stream = Async::<UnixStream>::connect(socket).await.ok()?;
        stream
            .write_all(line_of(verb, name, false).as_bytes())
            .await
            .ok()?;
        let mut answer = [0_u8; 1];
        match stream.read(&mut answer).await {
            Ok(1) => Some(answer[0]),
            _ => None,
        }
    };
    exchange
        .or(async {
            Timer::after(QUICK_LIMIT).await;
            None
        })
        .await
}

/// The face helper's answers to `has`, `add` and `clear`, as `linuxhello-face-helper` defines them.
mod answer {
    /// `has`: a model exists; `add`: a model was recorded; `clear`: no model is left.
    pub const DONE: u8 = 0;
    /// `has`: no model.
    pub const NO_MODEL: u8 = 1;
    /// `add`: Howdy saw no face, or more than one.
    pub const NO_FACE: u8 = 20;
    /// `add`: the camera saw only dark pictures.
    pub const TOO_DARK: u8 = 21;
    /// `check` and `add` with ` ir`: the camera is not an infrared one; Howdy did not run.
    pub const NOT_INFRARED: u8 = 22;
}

/// The face helper could not answer: it is not there, Howdy is not installed, or its answer was
/// not one of the expected ones. The Agent reports it as `Unavailable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelperUnavailable;

impl std::fmt::Display for HelperUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the face helper is unavailable")
    }
}

impl std::error::Error for HelperUnavailable {}

/// The settings page's face management through the face helper (ADR-0027, point 3; #315): whether
/// a user has a face model, a test, a recording and a deletion. It only ever asks for the account
/// name it is given; the Agent gives it the caller's own.
#[derive(Clone, Debug)]
pub struct FaceHelper {
    /// The helper's socket for checks and `has`.
    check: PathBuf,
    /// The helper's socket for recording and deleting.
    enrol: PathBuf,
}

impl Default for FaceHelper {
    fn default() -> Self {
        Self::with_sockets(SOCKET, ENROL_SOCKET)
    }
}

impl FaceHelper {
    /// The helper at the given sockets; for tests.
    #[must_use]
    pub fn with_sockets(check: impl Into<PathBuf>, enrol: impl Into<PathBuf>) -> Self {
        Self {
            check: check.into(),
            enrol: enrol.into(),
        }
    }

    /// Whether `name` has at least one face model.
    ///
    /// # Errors
    ///
    /// When the helper is not there, Howdy is not installed, or the answer is not one of the two.
    pub async fn has(&self, name: &str) -> Result<bool, HelperUnavailable> {
        match ask_quickly(&self.check, "has", name).await {
            Some(answer::DONE) => Ok(true),
            Some(answer::NO_MODEL) => Ok(false),
            _ => Err(HelperUnavailable),
        }
    }

    /// Deletes all of `name`'s face models; a user without one is done too.
    ///
    /// # Errors
    ///
    /// When the helper is not there, Howdy is not installed, or the models could not be removed.
    pub async fn clear(&self, name: &str) -> Result<(), HelperUnavailable> {
        match ask_quickly(&self.enrol, "clear", name).await {
            Some(answer::DONE) => Ok(()),
            _ => Err(HelperUnavailable),
        }
    }

    /// One recognition attempt for `name`, for the settings page's test: the face check of a
    /// sign-in, which signs nobody in. Success, failure with `not-recognised`, `too-dark` or, when
    /// `infrared` and the camera is not an infrared one, `not-infrared`, cancelled, or failure with
    /// no reason when the helper or Howdy could not run (`a_face_test_reports_why_it_failed`).
    pub fn test(&self, name: &str, infrared: bool, cancel: &Cancel) -> Outcome {
        match ask(&self.check, &line_of("check", name, infrared), cancel) {
            Some(None) => Outcome::new(PromptResult::Cancelled),
            Some(Some(code)) => test_outcome(code),
            None => failure(PromptReason::None),
        }
    }

    /// Records a new face model for `name`, next to those that exist. Success, failure with
    /// `no-face`, `too-dark` or, when `infrared` and the camera is not an infrared one,
    /// `not-infrared`, cancelled, or failure with no reason for anything else
    /// (`a_face_recording_reports_why_it_failed`).
    pub fn enrol(&self, name: &str, infrared: bool, cancel: &Cancel) -> Outcome {
        match ask(&self.enrol, &line_of("add", name, infrared), cancel) {
            Some(None) => Outcome::new(PromptResult::Cancelled),
            Some(Some(answer::DONE)) => Outcome::new(PromptResult::Success),
            Some(Some(answer::NO_FACE)) => failure(PromptReason::NoFace),
            Some(Some(answer::TOO_DARK)) => failure(PromptReason::TooDark),
            Some(Some(answer::NOT_INFRARED)) => failure(PromptReason::NotInfrared),
            _ => failure(PromptReason::None),
        }
    }
}

/// A failure for `reason`.
const fn failure(reason: PromptReason) -> Outcome {
    Outcome {
        reason,
        ..Outcome::new(PromptResult::Failure)
    }
}

/// What Howdy's exit code `code` means for a test: 0 a match, 11 no match in time, 13 only dark
/// pictures in time (Howdy 2.6.1's compare script), 12 aborted, 22 the helper's "not an infrared
/// camera"; anything else, a missing model (10) included, is a failure with no reason.
const fn test_outcome(code: u8) -> Outcome {
    match code {
        0 => Outcome::new(PromptResult::Success),
        11 => failure(PromptReason::NotRecognised),
        13 => failure(PromptReason::TooDark),
        answer::NOT_INFRARED => failure(PromptReason::NotInfrared),
        12 => Outcome::new(PromptResult::Cancelled),
        _ => failure(PromptReason::None),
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
        let line = line_of("check", &self.username, self.infrared);
        match ask(&self.socket, &line, cancel) {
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

/// What an answer of the helper, Howdy's exit code, means. The helper's 22, "not an infrared
/// camera", is unavailable like every other code not named here: the face cannot count, and the
/// other methods go on.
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
