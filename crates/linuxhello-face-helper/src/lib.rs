//! The face helper: runs Howdy for the Agent, outside the Agent's own process, unit and AppArmor
//! profile (ADR-0023, amendments of 2026-12-01 and 2026-12-02; #272 and #315, review finding R-08).
//!
//! In plain words: Howdy, the program that recognises a face with an infrared camera, is a Python
//! program with no bus interface. Until #272 the Agent started it as a child, and the child had
//! everything the Agent has: the Agent's account, its state directory with every user's PIN record,
//! the TPM provider's socket and the system bus. Howdy reads pictures from a camera before anyone
//! has signed in, so a flaw in it would have reached all of that. Now systemd starts this helper in
//! a unit of its own for every request, and the helper starts Howdy. The unit has the camera and
//! nothing of the Agent's.
//!
//! The helper runs in one of two roles, which its unit chooses and the Agent cannot ([`Role`]):
//!
//! - **check**, behind `/run/linuxhello-face/face.sock` and `linuxhello-face@.service`: a sign-in's
//!   face check and the settings page's test (`check <name>`), and whether a user has a face model
//!   (`has <name>`). This unit may read Howdy's face models and write nothing, so code reached
//!   through a crafted camera picture during a sign-in cannot change anyone's model.
//! - **enrol**, behind `/run/linuxhello-face/enrol.sock` and `linuxhello-face-enrol@.service`:
//!   recording a new face model (`add <name>`, Howdy's `howdy add`) and deleting all of a user's
//!   models (`clear <name>`). Only this unit may write Howdy's model folder, and the Agent asks it
//!   only after the person typed their PIN (ADR-0027, point 3).
//!
//! How one request goes. The Agent connects to the socket, which only the Agent's group may use.
//! systemd accepts the connection and starts one instance of the role's unit with the connection as
//! its standard input and output. The Agent sends one line: a verb, a space, an account name and a
//! newline. The helper checks that the verb belongs to its role and that the name is an account name
//! and nothing else, does the work and answers with one byte ([`DONE`] and the constants after it). When the Agent hangs up
//! before the answer (the sign-in or the enrolment ended another way), the helper ends Howdy at
//! once, so the camera is not held for nobody.
//!
//! What the helper refuses: a line that is not sent within [`NAME_LIMIT`], longer than
//! [`MAX_LINE`] bytes, with a verb of the other role, or with a name holding a character that
//! cannot be in an account name (`valid_name`); anything sent after the line. Howdy is run with a
//! fixed command line, an empty environment and no input, and Python is started with `-E -s`, so it
//! reads no `PYTHON*` environment variable and no package from the user's directory. It is not
//! started isolated (`-I`): that would also drop the script's own directory from the import path,
//! and Howdy's scripts import their sibling modules (`snapshot`, `recorders.video_capture`, the
//! `cli` package) from there. That directory is root's.
//!
//! C4 container: `faceHelper` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The longest account name accepted, in bytes: the limit of `useradd`.
pub const MAX_NAME: usize = 32;

/// The longest request line accepted, in bytes, without its newline: the longest verb, a space and
/// the longest name.
pub const MAX_LINE: usize = 5 + 1 + MAX_NAME;

/// How long the Agent has to send its request line, from the moment the helper starts reading.
pub const NAME_LIMIT: Duration = Duration::from_secs(2);

/// The longest Howdy may run, whatever its own timeout says. The unit stops the helper soon after
/// this too (`RuntimeMaxSec=`).
pub const CHILD_LIMIT: Duration = Duration::from_secs(60);

/// The answer when Howdy is not installed, could not be run, ran too long or was ended by a signal,
/// or a model file could not be removed. The Agent reads it, like every answer it does not know, as
/// "the face method is unavailable".
pub const NOT_RUN: u8 = 255;

/// The answer to `has` when the user has a face model, to `add` when a model was recorded, and to
/// `clear` when the user has no model any more. The other answers of these requests follow; the
/// answer to `check` is Howdy's own exit code.
pub const DONE: u8 = 0;

/// The answer to `has` when the user has no face model.
pub const NO_MODEL: u8 = 1;

/// The answer to `add` when Howdy recorded nothing, for a reason it did not name.
pub const FAILED: u8 = 2;

/// The answer to `add` when Howdy saw no face, or more than one.
pub const NO_FACE: u8 = 20;

/// The answer to `add` when the camera saw only dark or black pictures.
pub const TOO_DARK: u8 = 21;

/// How often a running Howdy, and the Agent's end of the connection, are looked at.
const POLL: Duration = Duration::from_millis(50);

/// How long Howdy gets to end after it was killed.
const REAP_LIMIT: Duration = Duration::from_secs(2);

/// How long the helper waits for the rest of Howdy's output once Howdy has ended.
const OUTPUT_LIMIT: Duration = Duration::from_secs(1);

/// The most of Howdy's output the helper keeps, in bytes: the last ones, where Howdy says why.
const OUTPUT_KEPT: usize = 64 * 1024;

/// The interpreter that runs Howdy's scripts.
const PYTHON: &str = "/usr/bin/python3";

/// Howdy's compare script, the program its own PAM module runs.
pub const COMPARE_SCRIPT: &str = "/lib/security/howdy/compare.py";

/// Howdy's command-line program, `howdy`, which records a face model with `howdy add`.
pub const CLI_SCRIPT: &str = "/lib/security/howdy/cli.py";

/// Where Howdy keeps each user's face models, as `<name>.dat`.
pub const MODELS: &str = "/lib/security/howdy/models";

/// What the helper is started to do. Its unit decides, by the argument it passes; the Agent's
/// request cannot change it (`a_verb_of_the_other_role_is_refused`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Checks a face and says whether a model exists; writes nothing (`linuxhello-face@.service`).
    Check,
    /// Records and deletes face models (`linuxhello-face-enrol@.service`).
    Enrol,
}

/// A request of the Agent, by its verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    /// `check`: one face check, answered with Howdy's exit code.
    Check,
    /// `has`: whether the user has a face model.
    Has,
    /// `add`: record a new face model next to those that exist.
    Add,
    /// `clear`: delete all of the user's face models.
    Clear,
}

impl Verb {
    /// The verb `word` names; `None` for any other word.
    fn parse(word: &[u8]) -> Option<Self> {
        match word {
            b"check" => Some(Self::Check),
            b"has" => Some(Self::Has),
            b"add" => Some(Self::Add),
            b"clear" => Some(Self::Clear),
            _ => None,
        }
    }

    /// The role that serves this verb.
    const fn role(self) -> Role {
        match self {
            Self::Check | Self::Has => Role::Check,
            Self::Add | Self::Clear => Role::Enrol,
        }
    }
}

/// A program the helper runs for a user: what to run and the arguments before the account name.
struct Program {
    /// The program.
    program: PathBuf,
    /// The arguments before the account name.
    arguments: Vec<String>,
}

impl Program {
    /// Starts the program for `name`, with an empty environment but for a fixed `PATH` and
    /// `SUDO_USER`, and no input. Standard output is kept when `keep_output` (to read Howdy's reason
    /// for a failed recording), and goes nowhere otherwise; standard error goes nowhere.
    ///
    /// `SUDO_USER` is set to the account name because Howdy's `cli.py` refuses to run without it
    /// (it expects to be started through `sudo`); the helper is root already.
    fn start(&self, name: &str, keep_output: bool) -> std::io::Result<Child> {
        Command::new(&self.program)
            .args(&self.arguments)
            .arg(name)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("SUDO_USER", name)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(if keep_output {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()
    }
}

/// Howdy as the helper runs it: the face check, the recording, and where the models are.
pub struct Howdy {
    /// The face check: Howdy's compare script.
    check: Program,
    /// The recording of a new model: `howdy add`.
    add: Program,
    /// The folder of the face models.
    models: PathBuf,
    /// The file whose absence means that Howdy is not installed: the compare script.
    presence: PathBuf,
}

impl Howdy {
    /// Howdy as it is installed: `/usr/bin/python3 -E -s /lib/security/howdy/compare.py <name>`
    /// for a check, `/usr/bin/python3 -E -s /lib/security/howdy/cli.py add -y -U <name>` for a
    /// recording, and the models in `/lib/security/howdy/models`.
    pub fn installed() -> Self {
        let python = |script: &str, rest: &[&str]| Program {
            program: PathBuf::from(PYTHON),
            arguments: ["-E", "-s", script]
                .iter()
                .chain(rest)
                .map(ToString::to_string)
                .collect(),
        };
        Self {
            check: python(COMPARE_SCRIPT, &[]),
            add: python(CLI_SCRIPT, &["add", "-y", "-U"]),
            models: PathBuf::from(MODELS),
            presence: PathBuf::from(COMPARE_SCRIPT),
        }
    }

    /// A stand-in whose check and recording both run `program` with `arguments` before the name,
    /// present when `presence` exists, with the models next to `presence` in `models/`; for tests.
    pub fn with_command(
        program: impl Into<PathBuf>,
        arguments: Vec<String>,
        presence: impl Into<PathBuf>,
    ) -> Self {
        let program = program.into();
        let presence = presence.into();
        let models = presence
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join("models");
        Self {
            check: Program {
                program: program.clone(),
                arguments: arguments.clone(),
            },
            add: Program { program, arguments },
            models,
            presence,
        }
    }

    /// The same stand-in with its models in `models`; for tests.
    #[must_use]
    pub fn with_models(mut self, models: impl Into<PathBuf>) -> Self {
        self.models = models.into();
        self
    }

    /// The model file of `name`.
    fn model_of(&self, name: &str) -> PathBuf {
        self.models.join(format!("{name}.dat"))
    }
}

/// How one connection ended, for the journal and the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The helper answered with this byte.
    Answered(u8),
    /// No request line came, or it was not one this role serves; nothing was run and nothing
    /// answered.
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

/// Reads one request line: bytes up to a newline, within [`NAME_LIMIT`] in all. `None` for no
/// newline in time or more than [`MAX_LINE`] bytes before it.
fn read_line(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let until = Instant::now() + NAME_LIMIT;
    let mut line = Vec::with_capacity(MAX_LINE);
    let mut byte = [0_u8; 1];
    loop {
        let left = until.checked_duration_since(Instant::now())?;
        stream
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => return Some(line),
            Ok(1) if line.len() < MAX_LINE => line.push(byte[0]),
            Ok(_) => return None,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// The request in `line` if `role` serves it: a verb of the role, one space and an account name.
fn request(line: &[u8], role: Role) -> Option<(Verb, String)> {
    let space = line.iter().position(|b| *b == b' ')?;
    let (word, name) = (&line[..space], &line[space + 1..]);
    let verb = Verb::parse(word).filter(|verb| verb.role() == role)?;
    if !valid_name(name) {
        return None;
    }
    Some((verb, String::from_utf8(name.to_vec()).ok()?))
}

/// Whether the Agent is still waiting: its end is open and it has sent nothing more. Data after the
/// request line is not part of the protocol, so it counts as gone too.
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

/// The answer to `add`, from Howdy's exit code `code` and what it printed. Howdy's `howdy add`
/// ends with 1 for every failure and says why only in text, so the reason is read from that text,
/// as it reads in Howdy 2.6.1 (`a_recording_without_a_face_says_so`,
/// `a_recording_in_the_dark_says_so`).
fn add_answer(code: u8, output: &str) -> u8 {
    if code == 0 || code == NOT_RUN {
        return code;
    }
    let output = output.to_lowercase();
    if output.contains("too dark") || output.contains("black frames") {
        TOO_DARK
    } else if output.contains("no face detected") || output.contains("multiple faces") {
        NO_FACE
    } else {
        FAILED
    }
}

/// Serves one connection from the Agent in `role`: reads the request line, does the work and
/// answers with one byte. Ends Howdy when the Agent leaves or after [`CHILD_LIMIT`]; never leaves
/// it running.
pub fn serve(stream: &mut UnixStream, howdy: &Howdy, role: Role) -> Outcome {
    let Some((verb, name)) = read_line(stream).and_then(|line| request(&line, role)) else {
        return Outcome::Refused;
    };
    let answer = if howdy.presence.exists() {
        match verb {
            Verb::Check => match run(&howdy.check, &name, stream, false) {
                Some((code, _)) => code,
                None => return Outcome::AgentLeft,
            },
            Verb::Add => match run(&howdy.add, &name, stream, true) {
                Some((code, output)) => add_answer(code, &output),
                None => return Outcome::AgentLeft,
            },
            Verb::Has => has(howdy, &name),
            Verb::Clear => clear(howdy, &name),
        }
    } else {
        NOT_RUN
    };
    let _ = stream.write_all(&[answer]);
    Outcome::Answered(answer)
}

/// Whether `name` has a face model: a model file that is not empty. Howdy deletes the file when the
/// last model is removed.
fn has(howdy: &Howdy, name: &str) -> u8 {
    match std::fs::metadata(howdy.model_of(name)) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => DONE,
        _ => NO_MODEL,
    }
}

/// Deletes all of `name`'s face models, as `howdy clear` does: the model file. A user without one
/// is done too (`clearing_twice_is_done_twice`).
fn clear(howdy: &Howdy, name: &str) -> u8 {
    match std::fs::remove_file(howdy.model_of(name)) {
        Ok(()) => DONE,
        Err(error) if error.kind() == ErrorKind::NotFound => DONE,
        Err(_) => NOT_RUN,
    }
}

/// Runs `program` for `name` and returns its answer and, when `keep_output`, what it printed;
/// `None`, with it ended, when the Agent left first. A program that cannot start is [`NOT_RUN`].
fn run(
    program: &Program,
    name: &str,
    stream: &mut UnixStream,
    keep_output: bool,
) -> Option<(u8, String)> {
    let Ok(mut child) = program.start(name, keep_output) else {
        return Some((NOT_RUN, String::new()));
    };
    let output = child.stdout.take().map(|mut out| {
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            // All of it is read, so that Howdy never blocks on a full pipe; only the end is kept.
            let mut kept = Vec::new();
            let mut chunk = [0_u8; 4096];
            loop {
                match out.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => kept.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
                if kept.len() > 2 * OUTPUT_KEPT {
                    kept.drain(..kept.len() - OUTPUT_KEPT);
                }
            }
            let _ = send.send(kept);
        });
        receive
    });
    let code = watch(&mut child, stream)?;
    let text = output
        .and_then(|receive| receive.recv_timeout(OUTPUT_LIMIT).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    Some((code, text))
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
