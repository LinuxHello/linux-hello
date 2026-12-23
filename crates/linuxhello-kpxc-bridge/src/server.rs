//! Answers one request on a connection, from the one passkey file of the person.
//!
//! C4 component: `kpxcProviderApi`
//!
//! systemd makes the listening socket and hands it to the bridge. The bridge runs as the person, and a
//! socket it made itself could be replaced by any program of that person, which would then be sent the
//! password (ADR-0035, amendment of 2026-12-22). So nothing here makes a socket: [`take_connection`]
//! takes one connection from systemd's, and [`serve`] reads one request from it within a time limit
//! and ends after one answer.
//!
//! The file is always [`FILE`] in the person's home directory. No request can name another (P-84).
//!
//! The password and the decrypted file are dropped before the answer is sent: they belong to
//! `answer`, which has returned by then.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::database::{Error, NewPasskey, PasskeyFile};
use crate::wire::{
    decode_request, encode_answer, read_frame, write_frame, Answer, Listed, Operation, Refusal,
    Request, MAX_REQUEST,
};

/// Where the passkey file is, below the person's home directory (ADR-0035).
pub const FILE: &str = ".local/share/linuxhello/passkeys.kdbx";

/// How long the Agent may take to send its whole request, and to take the answer. It is a limit on
/// the request and not on each read, so a sender that trickles does not hold the bridge.
pub const LIMIT: Duration = Duration::from_secs(2);

/// The passkey file of the person whose home directory is `home`, the variable systemd sets for the
/// unit's user. `None` when it is missing or not an absolute path.
#[must_use]
pub fn file_of(home: Option<OsString>) -> Option<PathBuf> {
    let home = PathBuf::from(home?);
    home.is_absolute().then(|| home.join(FILE))
}

/// How a connection ended, for the journal. Its text holds nothing of the request but the name of
/// the operation, and nothing of the file (P-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The operation was done.
    Done(&'static str),
    /// The operation was refused; the database's reason, when it had one.
    Refused(&'static str, Error),
    /// The answer did not fit its limit, so the request was refused.
    AnswerTooLong(&'static str),
    /// What came was not a request.
    NotARequest,
    /// No whole request came in time, or the connection failed.
    NothingCame(ErrorKind),
    /// The request was carried out, but the answer could not be sent.
    NotSent(&'static str, ErrorKind),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Done(name) => write!(f, "{name}: done"),
            Self::Refused(name, error) => write!(f, "{name}: refused: {error}"),
            Self::AnswerTooLong(name) => write!(f, "{name}: refused: the answer is too long"),
            Self::NotARequest => f.write_str("refused: what came is not a request"),
            Self::NothingCame(kind) => write!(f, "no request came: {kind}"),
            Self::NotSent(name, kind) => write!(f, "{name}: the answer was not sent: {kind}"),
        }
    }
}

/// A connection read against one deadline: before each read the time left becomes its timeout.
struct Deadline<'a> {
    /// The connection.
    stream: &'a UnixStream,
    /// When the time is up.
    until: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buffer)
    }
}

/// Takes one connection from `socket`, the listening socket systemd passes in. Whoever waits behind it
/// is served by the next start of the bridge.
///
/// # Errors
/// [`ErrorKind::InvalidInput`] when `socket` is not a listening socket, and the error of taking the
/// connection.
pub fn take_connection(socket: OwnedFd) -> io::Result<UnixStream> {
    if !rustix::net::sockopt::socket_acceptconn(&socket).unwrap_or(false) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let (connection, _) = UnixListener::from(socket).accept()?;
    connection.set_nonblocking(false)?;
    Ok(connection)
}

/// Reads one request from `stream` within `limit`, carries it out on the passkey file at `path` and
/// answers. Whatever was asked, there is at most one answer, and nothing is read after it.
pub fn serve(stream: &mut UnixStream, path: &Path, limit: Duration) -> Outcome {
    let read = read_frame(
        &mut Deadline {
            stream,
            until: Instant::now() + limit,
        },
        MAX_REQUEST,
    );
    // The bytes of the request, which hold the password, are wiped at the end of this match.
    let request = match read {
        Ok(body) => body.and_then(|body| decode_request(&body)),
        // A request that was cut short is refused like any other that is not whole.
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => None,
        Err(error) => return Outcome::NothingCame(error.kind()),
    };
    let (outcome, body) = match request {
        None => (Outcome::NotARequest, None),
        Some(request) => {
            let name = request.operation.name();
            match answer(request, path) {
                Ok(answer) => match encode_answer(&answer) {
                    Some(body) => (Outcome::Done(name), Some(body)),
                    None => (Outcome::AnswerTooLong(name), None),
                },
                Err(error) => (Outcome::Refused(name, error), None),
            }
        }
    };
    let refusal = match outcome {
        Outcome::Refused(_, error) => Refusal::from(error),
        Outcome::NotARequest => Refusal::BadRequest,
        _ => Refusal::Failed,
    };
    let body = body.unwrap_or_else(|| vec![refusal as u8]);
    let sent = stream
        .set_write_timeout(Some(limit))
        .and_then(|()| write_frame(stream, &body));
    match (outcome, sent) {
        (Outcome::Done(name), Err(error)) => Outcome::NotSent(name, error.kind()),
        (outcome, _) => outcome,
    }
}

/// Carries out `request` on the passkey file at `path`. It takes the request, so that the password,
/// and the decrypted file with every private key in it, are gone when it returns.
///
/// # Errors
/// The database's.
fn answer(request: Request, path: &Path) -> Result<Answer, Error> {
    let file = PasskeyFile::new(path, request.password);
    Ok(match request.operation {
        Operation::SetUp => {
            set_up(&file, path)?;
            Answer::Ready
        }
        Operation::List { relying_party } => Answer::Listed(
            file.open()?
                .passkeys(&relying_party)
                .into_iter()
                .map(|passkey| Listed {
                    credential_id: passkey.credential_id,
                    user_handle: passkey.user_handle,
                    user_name: passkey.user_name,
                    backup_eligible: passkey.backup_eligible,
                    backup_state: passkey.backup_state,
                })
                .collect(),
        ),
        Operation::Create {
            relying_party,
            user_handle,
            user_name,
        } => {
            let created = file.add(&NewPasskey {
                relying_party: &relying_party,
                user_handle: &user_handle,
                user_name: &user_name,
            })?;
            Answer::Created {
                credential_id: created.credential_id,
                public_key: created.public_key,
            }
        }
        Operation::Sign {
            relying_party,
            credential_id,
            authenticator_data,
            client_data_hash,
        } => Answer::Signed(file.open()?.sign(
            &relying_party,
            &credential_id,
            &authenticator_data,
            &client_data_hash,
        )?),
        Operation::Delete {
            relying_party,
            credential_id,
        } => {
            file.delete(&relying_party, &credential_id)?;
            Answer::Deleted
        }
    })
}

/// Makes the passkey file at `path` when there is none, or checks that the password opens the one
/// that is there. A file is never replaced: one that appears in between is opened like any other
/// (`a_passkey_file_is_made_only_where_there_is_none`).
///
/// Only the last directory is made, for the person alone; the bridge's profile grants nothing above
/// it.
///
/// # Errors
/// The database's; [`Error::Write`] when the directory cannot be made.
fn set_up(file: &PasskeyFile, path: &Path) -> Result<(), Error> {
    match file.open() {
        Err(Error::Read(ErrorKind::NotFound)) => {}
        opened => return opened.map(|_| ()),
    }
    if let Some(directory) = path.parent() {
        match std::fs::DirBuilder::new().mode(0o700).create(directory) {
            Err(error) if error.kind() != ErrorKind::AlreadyExists => {
                return Err(Error::Write(error.kind()));
            }
            _ => {}
        }
    }
    match file.create() {
        Err(Error::Write(ErrorKind::AlreadyExists)) => file.open().map(|_| ()),
        created => created,
    }
}
