//! The Agent's side of the conversation with the KeePassXC bridge: one request on a fresh connection
//! to the socket that systemd holds for one person, and the answer.
//!
//! C4 component: `kpxcProviderApi`
//!
//! The client has no code that opens the passkey file. It sends the file's password with the request
//! and wipes its copies when it is done. Every wait has a limit, so a bridge that hangs makes the call
//! fail and holds nobody up.

use std::fmt;
use std::io::{ErrorKind, Read};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::wire::{
    decode_answer, encode_request, read_frame, write_frame, Answer, Operation, Refusal, Request,
    MAX_ANSWER,
};

/// Where systemd makes the sockets, one per person (`linuxhello-kpxc-bridge@.socket`).
pub const SOCKET_DIRECTORY: &str = "/run/linuxhello-kpxc";

/// How long a socket that systemd was just asked for may take to appear.
const APPEARS_WITHIN: Duration = Duration::from_secs(5);
/// How often it is looked for meanwhile.
const LOOK_EVERY: Duration = Duration::from_millis(20);
/// How long the whole answer may take. Opening the file is slow on purpose, so that its password is
/// hard to guess, and making the file opens it once more to check it.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(30);

/// Why the bridge did not do what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    /// The bridge refused, and this is why.
    Refused(Refusal),
    /// The bridge is not there, did not answer in time or answered something else.
    Failed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Failed => f.write_str("the KeePassXC bridge did not answer"),
        }
    }
}

impl std::error::Error for ClientError {}

/// The socket of the person `uid` in `directory`, which is [`SOCKET_DIRECTORY`] outside a test.
#[must_use]
pub fn socket_of(directory: &Path, uid: u32) -> PathBuf {
    directory.join(format!("{uid}.sock"))
}

/// Sends `request` to the bridge behind `socket` and returns its answer, which is one to this
/// request; the whole answer has to come within `limit`.
///
/// # Errors
/// [`ClientError`]; a refusal of the bridge is one too.
pub fn ask(socket: &Path, request: &Request, limit: Duration) -> Result<Answer, ClientError> {
    let body = encode_request(request).ok_or(ClientError::Failed)?;
    let mut stream = connect(socket)?;
    stream
        .set_write_timeout(Some(limit))
        .and_then(|()| write_frame(&mut stream, &body))
        .map_err(|_| ClientError::Failed)?;
    drop(body);
    let mut reader = Deadline {
        stream: &stream,
        until: Instant::now() + limit,
    };
    let answer = read_frame(&mut reader, MAX_ANSWER)
        .ok()
        .flatten()
        .and_then(|body| decode_answer(&body))
        .ok_or(ClientError::Failed)?;
    match answer {
        Answer::Refused(refusal) => Err(ClientError::Refused(refusal)),
        answer if answers(&answer, &request.operation) => Ok(answer),
        _ => Err(ClientError::Failed),
    }
}

/// Whether `answer` is the kind of answer that `operation` gets.
fn answers(answer: &Answer, operation: &Operation) -> bool {
    matches!(
        (answer, operation),
        (Answer::Ready, Operation::SetUp)
            | (Answer::AllListed(_), Operation::ListAll)
            | (Answer::Listed(_), Operation::List { .. })
            | (Answer::Created { .. }, Operation::Create { .. })
            | (Answer::Signed(_), Operation::Sign { .. })
            | (Answer::Deleted, Operation::Delete { .. })
    )
}

/// A connection to `socket`. systemd says that it accepted the start of a socket before the socket is
/// there, so one that is missing is waited for.
fn connect(socket: &Path) -> Result<UnixStream, ClientError> {
    let until = Instant::now() + APPEARS_WITHIN;
    loop {
        match UnixStream::connect(socket) {
            Ok(stream) => return Ok(stream),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused
                ) && Instant::now() < until =>
            {
                std::thread::sleep(LOOK_EVERY);
            }
            Err(_) => return Err(ClientError::Failed),
        }
    }
}

/// A connection read against one deadline: before each read the time left becomes its timeout.
pub(crate) struct Deadline<'a> {
    /// The connection.
    pub(crate) stream: &'a UnixStream,
    /// When the time is up.
    pub(crate) until: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buffer)
    }
}
