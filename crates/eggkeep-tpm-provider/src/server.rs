//! The provider's end: listens on a socket, takes one request per connection from the Agent and
//! only from the Agent, and does it with the TPM.
//!
//! Who may ask is decided by the peer credentials of the connection (`SO_PEERCRED`: the kernel's
//! word), never by the request: only the user id the provider was started for (the Agent's) is
//! served, and every refusal is a closed connection, so a refusal does not say which rule failed.
//! The socket is in a directory only the provider's own user can change, so nobody can replace it.
//!
//! The provider keeps no key: the blobs come with each request and go back with each answer. It
//! keeps the TPM connection and the storage primary.
//!
//! C4 component: `tpmProviderApi` ([workspace.dsl](https://github.com/Eggkeep/eggkeep-architecture/blob/main/workspace.dsl))

use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub mod watchdog;

use zeroize::Zeroizing;

use crate::keys::{Credential, Tpm, TpmError};
use crate::wire::{
    decode_request, encode_credential, encode_enrolled, encode_limits, encode_password,
    encode_response, encode_signature, read_frame, write_frame, Blobs, MadeCredential, Password,
    Request, Response, STATUS_FAILED, STATUS_LOCKED, STATUS_OK, STATUS_WRONG,
};

/// How long a client may take to send its whole request: a slow or silent one is dropped. It is a
/// limit on the request, not on each read, so a client that sends a byte now and then cannot hold
/// the provider's only thread (`a_client_that_trickles_its_request_is_dropped_at_the_limit`,
/// review finding R-29, #371).
const CLIENT_LIMIT: Duration = Duration::from_secs(2);

/// A stream read against one deadline: before each read the time left becomes the read timeout,
/// and once none is left the read fails with `TimedOut`.
struct Deadline<'a> {
    /// The client's connection.
    stream: &'a UnixStream,
    /// When the request must have arrived.
    until: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

/// Reads one request frame from `stream`, all of it within `limit`.
///
/// # Errors
///
/// The I/O error of the stream, `TimedOut` or `WouldBlock` when the limit is reached.
fn read_request(
    stream: &UnixStream,
    limit: Duration,
) -> io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    read_frame(&mut Deadline {
        stream,
        until: Instant::now() + limit,
    })
}

/// How many requests in a row the TPM may fail before the provider gives up and exits, so that its
/// unit starts it again with a new connection and a new primary (review finding R-29, #371). A
/// wrong PIN and a locked TPM are answers, not failures.
pub const MAX_FAILURES_IN_A_ROW: u32 = 5;

/// Whether the TPM still does what it is asked: a run of failures means the connection or the
/// primary handle is gone, which nothing inside the process repairs.
#[derive(Debug, Default)]
pub struct Health {
    /// Failures since the last request that did not fail.
    in_a_row: u32,
}

impl Health {
    /// Notes one answer of the TPM; `true` when the provider must stop
    /// (`a_run_of_failures_ends_the_provider_and_an_answer_ends_the_run`).
    pub fn note(&mut self, failed: bool) -> bool {
        if failed {
            self.in_a_row = self.in_a_row.saturating_add(1);
        } else {
            self.in_a_row = 0;
        }
        self.in_a_row >= MAX_FAILURES_IN_A_ROW
    }
}

/// The provider's socket and the TPM behind it.
pub struct Server {
    /// The listening socket.
    listener: UnixListener,
    /// The TPM.
    tpm: Tpm,
    /// Whether a request is running and since when, for the watchdog's thread.
    busy: Arc<watchdog::Busy>,
    /// The only user id that is served.
    agent_uid: u32,
    /// How the TPM has been answering.
    health: Health,
}

impl Server {
    /// Binds the socket at `path`, to serve the user `agent_uid` with `tpm`. The socket belongs to
    /// the group `agent_gid` (the Agent's) and is open to that group and its owner only (mode 0660),
    /// so that the kernel refuses every other user at the door, before the peer credentials are asked.
    /// The provider must be a member of that group. The directory that
    /// holds it must be owned by `owner_uid` and writable by nobody else; a stale socket of an
    /// earlier run is removed, and anything else at `path` is refused.
    ///
    /// # Errors
    ///
    /// An error when the directory is not safe, `path` holds something that is not a socket, or
    /// binding fails.
    pub fn bind(
        path: &Path,
        owner_uid: u32,
        agent_uid: u32,
        agent_gid: u32,
        tpm: Tpm,
    ) -> io::Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "no directory"))?;
        let dir = std::fs::symlink_metadata(parent)?;
        if !dir.is_dir() || dir.uid() != owner_uid || dir.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "the directory of the provider's socket is not private to the provider",
            ));
        }
        match std::fs::symlink_metadata(path) {
            Ok(old) if old.file_type().is_socket() && old.uid() == owner_uid => {
                std::fs::remove_file(path)?;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    "something that is not the provider's socket is in the way",
                ));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(path)?;
        // The Agent's group and nobody else may connect; and of those only the Agent's user is
        // served, by the peer credentials.
        std::os::unix::fs::chown(path, None, Some(agent_gid))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        Ok(Self {
            listener,
            tpm,
            busy: Arc::new(watchdog::Busy::default()),
            agent_uid,
            health: Health::default(),
        })
    }

    /// What the watchdog's thread reads to tell whether the provider is stuck in a request.
    pub fn busy(&self) -> Arc<watchdog::Busy> {
        Arc::clone(&self.busy)
    }

    /// Takes one connection and handles it. A refused client is not an error.
    ///
    /// # Errors
    ///
    /// An error of accepting the connection.
    pub fn serve_one(&mut self) -> io::Result<()> {
        let (stream, _) = self.listener.accept()?;
        self.busy.begin();
        self.handle(stream);
        self.busy.end();
        Ok(())
    }

    /// Serves until the TPM has failed [`MAX_FAILURES_IN_A_ROW`] requests in a row, and returns why;
    /// an error of accepting is waited out for 100 ms. The caller exits, and the unit starts the
    /// provider again, which makes a new connection and a new primary: an invalid handle does not
    /// leave every later request failing for ever.
    pub fn serve_forever(mut self) -> String {
        loop {
            if self.serve_one().is_err() {
                std::thread::sleep(Duration::from_millis(100));
            }
            if self.health.in_a_row >= MAX_FAILURES_IN_A_ROW {
                return format!(
                    "the TPM failed {MAX_FAILURES_IN_A_ROW} requests in a row; starting again"
                );
            }
        }
    }

    /// Handles one connection: the user, the request, the TPM, the answer.
    fn handle(&mut self, mut stream: UnixStream) {
        let Some(uid) = peer_uid(&stream) else { return };
        if uid != self.agent_uid || stream.set_write_timeout(Some(CLIENT_LIMIT)).is_err() {
            return;
        }
        let Ok(Some(body)) = read_request(&stream, CLIENT_LIMIT) else {
            return;
        };
        let Some(request) = decode_request(&body) else {
            return;
        };
        // The Agent gives up after a time and closes the connection. A check that was queued
        // behind a slow one is not made for a client that is no longer there: the TPM would count a
        // wrong try that the Agent never records (#345, review finding R-02).
        if client_gone(&stream) {
            return;
        }
        let keys_and_unlock = match &request {
            Request::EnrolWithUnlock {
                pin,
                agent,
                agent_auth,
            } => Some(self.tpm.enrol_with_unlock(pin, agent, agent_auth)),
            // A PIN change counts a wrong current PIN, so it is held back like a check when one
            // more wrong try would lock the TPM for everyone.
            Request::ChangePin { .. } if matches!(self.tpm.has_headroom(), Ok(false)) => {
                eprintln!(
                    "eggkeep-tpm-provider: not asking the TPM: one more wrong try would lock it for everyone"
                );
                let _ = write_frame(&mut stream, &[STATUS_FAILED]);
                return;
            }
            Request::ChangePin {
                root,
                unlock,
                old,
                new,
            } => Some(self.tpm.change_pin(root, unlock, old, new)),
            _ => None,
        };
        if let Some(outcome) = keys_and_unlock {
            let body = match outcome {
                Ok((root, unlock)) => {
                    self.health.note(false);
                    encode_enrolled(&root, &unlock).unwrap_or_else(|| vec![STATUS_FAILED])
                }
                Err(TpmError::Locked) => {
                    self.health.note(false);
                    vec![STATUS_LOCKED]
                }
                Err(TpmError::Failed(text)) => {
                    eprintln!("eggkeep-tpm-provider: the TPM refused a request: {text}");
                    self.health.note(true);
                    vec![STATUS_FAILED]
                }
            };
            let _ = write_frame(&mut stream, &body);
            return;
        }
        if matches!(request, Request::Limits) {
            let body = match self.tpm.limits() {
                Ok(limits) => encode_limits(&limits),
                Err(TpmError::Locked) => vec![STATUS_LOCKED],
                Err(TpmError::Failed(text)) => {
                    eprintln!("eggkeep-tpm-provider: the TPM refused a request: {text}");
                    self.health.note(true);
                    vec![STATUS_FAILED]
                }
            };
            if matches!(body.first(), Some(&STATUS_OK) | Some(&STATUS_LOCKED)) {
                self.health.note(false);
            }
            let _ = write_frame(&mut stream, &body);
            return;
        }
        if let Some(body) = self.passkey(&request) {
            let _ = write_frame(&mut stream, &body);
            return;
        }
        if let Some(body) = self.password(&request) {
            let _ = write_frame(&mut stream, &body);
            return;
        }
        let answer = self.answer(request);
        if let Some(body) = encode_response(&answer) {
            let _ = write_frame(&mut stream, &body);
        }
    }

    /// Whether `request` checks a PIN while one more wrong try would come within `RESERVED_TRIES`
    /// of the TPM's limit; it is then not asked of the TPM, and logged.
    fn held_back(&mut self, request: &Request) -> bool {
        let held = matches!(
            request,
            Request::Verify { .. }
                | Request::ChangeAuth { .. }
                | Request::HistoryMacs { .. }
                | Request::VerifyBound { .. }
                | Request::OpenWindow { .. }
                | Request::MakeCredential { .. }
                | Request::SignWithCredential { .. }
                | Request::SealPassword { .. }
                | Request::UnsealPassword { .. }
        ) && matches!(self.tpm.has_headroom(), Ok(false));
        if held {
            eprintln!(
                "eggkeep-tpm-provider: not asking the TPM: one more wrong try would lock it for everyone"
            );
        }
        held
    }

    /// The answer to a passkey request (#583), or `None` for any other request. A refusal is the
    /// status byte alone: [`STATUS_WRONG`] for a wrong PIN or a closed window, [`STATUS_LOCKED`] in
    /// lockout, [`STATUS_FAILED`] otherwise. The `_by_match` requests carry no PIN and count
    /// nothing, so only the two with a PIN are held back near the TPM's limit.
    fn passkey(&mut self, request: &Request) -> Option<Vec<u8>> {
        let made = |made: Option<Credential>| {
            made.map(|credential| {
                encode_credential(&MadeCredential {
                    site_key: credential.site_key,
                    key: credential.key,
                    public: credential.public,
                })
                .unwrap_or_else(|| vec![STATUS_FAILED])
            })
        };
        let signed = |signature: Option<[u8; 64]>| signature.map(|s| encode_signature(&s));
        let outcome = match request {
            Request::MakeCredential { .. } | Request::SignWithCredential { .. }
                if self.held_back(request) =>
            {
                self.health.note(false);
                return Some(vec![STATUS_FAILED]);
            }
            Request::MakeCredential {
                root,
                unlock,
                pin,
                site_key,
                rp_id_hash,
            } => self
                .tpm
                .make_credential(root, unlock.as_ref(), pin, site_key.as_ref(), rp_id_hash)
                .map(made),
            Request::SignWithCredential {
                root,
                unlock,
                pin,
                site_key,
                key,
                rp_id_hash,
                digest,
            } => self
                .tpm
                .sign_with_credential(
                    root,
                    unlock.as_ref(),
                    pin,
                    site_key,
                    key,
                    rp_id_hash,
                    digest,
                )
                .map(signed),
            Request::MakeCredentialByMatch {
                root,
                unlock,
                agent,
                agent_auth,
                site_key,
                rp_id_hash,
            } => self
                .tpm
                .make_credential_by_match(
                    root,
                    unlock,
                    agent,
                    agent_auth,
                    site_key.as_ref(),
                    rp_id_hash,
                )
                .map(made),
            Request::SignWithCredentialByMatch {
                root,
                unlock,
                agent,
                agent_auth,
                site_key,
                key,
                rp_id_hash,
                digest,
            } => self
                .tpm
                .sign_with_credential_by_match(
                    root, unlock, agent, agent_auth, site_key, key, rp_id_hash, digest,
                )
                .map(signed),
            _ => return None,
        };
        Some(match outcome {
            Ok(Some(body)) => {
                self.health.note(false);
                body
            }
            Ok(None) => {
                self.health.note(false);
                vec![STATUS_WRONG]
            }
            Err(TpmError::Locked) => {
                self.health.note(false);
                vec![STATUS_LOCKED]
            }
            Err(TpmError::Failed(text)) => {
                // The text is the TPM stack's own and carries no PIN.
                eprintln!("eggkeep-tpm-provider: the TPM refused a request: {text}");
                self.health.note(true);
                vec![STATUS_FAILED]
            }
        })
    }

    /// The answer to a request for the password of the passkey file (ADR-0035, #673), in a buffer
    /// that is wiped when dropped, or `None` for any other request. Refusals are as for a passkey
    /// request, and the request with a match counts nothing.
    fn password(&mut self, request: &Request) -> Option<Zeroizing<Vec<u8>>> {
        if !matches!(
            request,
            Request::UnsealPassword { .. } | Request::UnsealPasswordByMatch { .. }
        ) {
            return None;
        }
        if self.held_back(request) {
            self.health.note(false);
            return Some(Zeroizing::new(vec![STATUS_FAILED]));
        }
        let outcome: Result<Option<Password>, TpmError> = match request {
            Request::UnsealPassword {
                root,
                unlock,
                pin,
                sealed,
            } => self.tpm.unseal_password(root, unlock.as_ref(), pin, sealed),
            Request::UnsealPasswordByMatch {
                root,
                unlock,
                agent,
                agent_auth,
                sealed,
            } => self
                .tpm
                .unseal_password_by_match(root, unlock, agent, agent_auth, sealed),
            _ => return None,
        };
        Some(match outcome {
            Ok(Some(password)) => {
                self.health.note(false);
                encode_password(&password)
            }
            Ok(None) => {
                self.health.note(false);
                Zeroizing::new(vec![STATUS_WRONG])
            }
            Err(TpmError::Locked) => {
                self.health.note(false);
                Zeroizing::new(vec![STATUS_LOCKED])
            }
            Err(TpmError::Failed(text)) => {
                // The text is the TPM stack's own and carries no PIN and no password.
                eprintln!("eggkeep-tpm-provider: the TPM refused a request: {text}");
                self.health.note(true);
                Zeroizing::new(vec![STATUS_FAILED])
            }
        })
    }

    /// What the TPM says to a request.
    fn answer(&mut self, request: Request) -> Response {
        // The TPM keeps one counter of wrong tries for the whole machine and a lockout needs an
        // administrator: a check of a PIN is not made when one more wrong try would come within
        // `RESERVED_TRIES` of the limit, whatever the PIN is. It is a refusal, not a failure of the
        // TPM, and the Agent reads it as "cannot check now", never as a wrong PIN.
        if self.held_back(&request) {
            self.health.note(false);
            return Response {
                status: STATUS_FAILED,
                blobs: None,
                macs: Vec::new(),
            };
        }
        let outcome = match request {
            Request::Limits => Err(TpmError::Failed("limits are answered elsewhere".into())),
            Request::IsSoftware => self
                .tpm
                .is_software()
                .map(|software| (status_of(software), None::<Blobs>, Vec::new())),
            Request::Loads { blobs, unlock } => self
                .tpm
                .root_key_loads_bound(&blobs, unlock.as_ref())
                .map(|loads| {
                    let status = if loads { STATUS_OK } else { STATUS_WRONG };
                    (status, None::<Blobs>, Vec::new())
                }),
            Request::Enrol { auth } => self
                .tpm
                .enrol(&auth)
                .map(|b| (STATUS_OK, Some(b), Vec::new())),
            Request::MakeAgentKey { auth } => self
                .tpm
                .make_agent_key(&auth)
                .map(|b| (STATUS_OK, Some(b), Vec::new())),
            Request::Verify { blobs, auth } => self.tpm.verify(&blobs, &auth).map(|right| {
                let status = if right { STATUS_OK } else { STATUS_WRONG };
                (status, None::<Blobs>, Vec::new())
            }),
            Request::ChangeAuth { blobs, old, new } => self
                .tpm
                .change_auth(&blobs, &old, &new)
                .map(|b| (STATUS_OK, Some(b), Vec::new())),
            Request::HistoryMacs {
                blobs,
                auth,
                key,
                inputs,
                unlock,
            } => self
                .tpm
                .history_macs_bound(&blobs, unlock.as_ref(), &auth, key.as_ref(), &inputs)
                .map(|done| match done {
                    Some((key, macs)) => (STATUS_OK, Some(key), macs),
                    None => (STATUS_WRONG, None, Vec::new()),
                }),
            Request::EnrolWithUnlock { .. } | Request::ChangePin { .. } => Err(TpmError::Failed(
                "an enrolment and a PIN change are answered elsewhere".into(),
            )),
            Request::MakeCredential { .. }
            | Request::SignWithCredential { .. }
            | Request::MakeCredentialByMatch { .. }
            | Request::SignWithCredentialByMatch { .. } => Err(TpmError::Failed(
                "a passkey request is answered elsewhere".into(),
            )),
            Request::UnsealPassword { .. } | Request::UnsealPasswordByMatch { .. } => Err(
                TpmError::Failed("a request for the password is answered elsewhere".into()),
            ),
            Request::SealPassword {
                root,
                unlock,
                pin,
                password,
            } => self
                .tpm
                .seal_password(&root, unlock.as_ref(), &pin, &password)
                .map(|sealed| (status_of(sealed.is_some()), sealed, Vec::new())),
            Request::VerifyBound { root, unlock, auth } => self
                .tpm
                .verify_bound(&root, &auth, Some(&unlock))
                .map(|right| (status_of(right), None::<Blobs>, Vec::new())),
            Request::OpenWindow { root, unlock, pin } => self
                .tpm
                .open_window(&root, &unlock, &pin)
                .map(|right| (status_of(right), None::<Blobs>, Vec::new())),
            Request::CloseWindow {
                root,
                unlock,
                agent,
                agent_auth,
            } => self
                .tpm
                .close_window(&root, &unlock, &agent, &agent_auth)
                .map(|_| (STATUS_OK, None::<Blobs>, Vec::new())),
            Request::OpenWindowByMatch {
                root,
                unlock,
                agent,
                agent_auth,
            } => self
                .tpm
                .open_window_by_match(&root, &unlock, &agent, &agent_auth)
                .map(|open| (status_of(open), None::<Blobs>, Vec::new())),
            Request::PinTypedSinceStart { unlock } => self
                .tpm
                .window(&unlock)
                .map(|value| (status_of(value.is_some()), None::<Blobs>, Vec::new())),
            Request::ForgetUnlock { unlock } => self
                .tpm
                .forget_unlock(&unlock)
                .map(|()| (STATUS_OK, None::<Blobs>, Vec::new())),
            Request::WindowIsOpen { unlock } => self
                .tpm
                .window(&unlock)
                .map(|value| (status_of(value == Some(1)), None::<Blobs>, Vec::new())),
            Request::OpenByMatch {
                root,
                unlock,
                agent,
                agent_auth,
            } => self
                .tpm
                .open_by_match(&root, &unlock, &agent, &agent_auth)
                .map(|opened| (status_of(opened), None::<Blobs>, Vec::new())),
        };
        match outcome {
            Ok((status, blobs, macs)) => {
                self.health.note(false);
                Response {
                    status,
                    blobs,
                    macs,
                }
            }
            Err(TpmError::Locked) => {
                self.health.note(false);
                Response {
                    status: STATUS_LOCKED,
                    blobs: None,
                    macs: Vec::new(),
                }
            }
            Err(TpmError::Failed(text)) => {
                // The text is the TPM stack's own and carries no PIN; the client only learns "failed".
                eprintln!("eggkeep-tpm-provider: the TPM refused a request: {text}");
                self.health.note(true);
                Response {
                    status: STATUS_FAILED,
                    blobs: None,
                    macs: Vec::new(),
                }
            }
        }
    }
}

/// Whether the client of `stream` has closed its end, which it does when it gives up on the answer.
/// Asked after the whole request was read, so that the next byte of a client that waits is none
/// yet (the client keeps the connection open until it has its answer, which the Agent's client
/// does), and a client that has gone reads as the end of the stream
/// (`a_request_whose_client_has_already_gone_is_not_asked_of_the_tpm`).
pub fn client_gone(stream: &UnixStream) -> bool {
    use std::io::Read;
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0_u8; 1];
    let mut reader = stream;
    let gone = matches!(reader.read(&mut byte), Ok(0));
    let _ = stream.set_nonblocking(false);
    gone
}

/// The user id and the group id of the account `name` in the text of `/etc/passwd`; `None` for a
/// name that has no line.
pub fn ids_of(name: &str, passwd: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let account = fields.next()?;
        let _password = fields.next()?;
        let uid: u32 = fields.next()?.parse().ok()?;
        let gid: u32 = fields.next()?.parse().ok()?;
        (account == name).then_some((uid, gid))
    })
}

/// The user id of the process at the other end of `stream`, as the kernel reports it.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    Some(
        rustix::net::sockopt::socket_peercred(stream)
            .ok()?
            .uid
            .as_raw(),
    )
}

/// [`STATUS_OK`] for `true`, [`STATUS_WRONG`] for `false`.
fn status_of(yes: bool) -> u8 {
    if yes {
        STATUS_OK
    } else {
        STATUS_WRONG
    }
}

#[cfg(test)]
mod tests {
    use super::{ids_of, read_request, Health, MAX_FAILURES_IN_A_ROW};
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    /// R-29, #371: a client that sends a byte well within each read's time, but never the whole
    /// request in time, is dropped when the limit for the whole request is reached.
    #[test]
    fn a_client_that_trickles_its_request_is_dropped_at_the_limit() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let trickle = std::thread::spawn(move || {
            // A frame of 64 bytes, announced, then one byte every 100 ms: 6.4 s in all.
            let _ = client.write_all(&64_u32.to_be_bytes());
            for _ in 0..64 {
                std::thread::sleep(Duration::from_millis(100));
                if client.write_all(&[0]).is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let read = read_request(&server, Duration::from_millis(500));
        let took = started.elapsed();
        assert!(
            read.is_err(),
            "the request did not arrive in time: {read:?}"
        );
        assert!(
            took < Duration::from_millis(900),
            "dropped at the limit, not after {took:?}"
        );
        drop(server);
        trickle.join().unwrap();
    }

    /// A request that arrives within the limit is read whole, even in several pieces.
    #[test]
    fn a_request_sent_in_pieces_within_the_limit_is_read() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            client.write_all(&3_u32.to_be_bytes()).unwrap();
            for b in [1_u8, 2, 3] {
                std::thread::sleep(Duration::from_millis(20));
                client.write_all(&[b]).unwrap();
            }
        });
        let body = read_request(&server, Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(&body[..], &[1, 2, 3]);
        sender.join().unwrap();
    }

    #[test]
    fn a_run_of_failures_ends_the_provider_and_an_answer_ends_the_run() {
        let mut health = Health::default();
        for _ in 0..MAX_FAILURES_IN_A_ROW - 1 {
            assert!(!health.note(true));
        }
        // An answer (a right or wrong PIN, a lock) shows the TPM works: the count starts again.
        assert!(!health.note(false));
        for _ in 0..MAX_FAILURES_IN_A_ROW - 1 {
            assert!(!health.note(true));
        }
        assert!(
            health.note(true),
            "the last failure of the run stops the provider"
        );
    }

    #[test]
    fn an_account_is_found_by_name_in_the_passwd_text() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\neggkeep:x:988:987:Agent:/var/lib/eggkeep:/usr/sbin/nologin\n# n\nbroken\n";
        assert_eq!(ids_of("eggkeep", passwd), Some((988, 987)));
        assert_eq!(ids_of("root", passwd), Some((0, 0)));
        assert_eq!(
            ids_of("linuxhell", passwd),
            None,
            "a prefix is not the name"
        );
        assert_eq!(ids_of("nobody", passwd), None);
        assert_eq!(ids_of("eggkeep", ""), None);
        assert_eq!(ids_of("eggkeep", "eggkeep:x:988\n"), None, "no group");
    }
}
