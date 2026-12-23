//! What the Agent and the KeePassXC bridge say to each other over a local socket.
//!
//! C4 component: `kpxcProviderApi`
//!
//! In plain words: the Agent asks for one thing on a connection, such as "sign for this website",
//! and sends the password of the passkey file with it, because the bridge keeps no password. The
//! bridge answers with one byte that says how it went, and the result. The password travels on a
//! socket and never on the message bus (ADR-0035, amendment of 2026-12-22).
//!
//! A message is a frame: four bytes of length (big endian) and the body. A request body is one
//! operation byte, the password and the operation's fields; each field is a two-byte length and its
//! bytes. An answer body is one status byte; when that is "done", the operation byte and the
//! result follow. Each message has exactly one encoding.
//!
//! [`Request`] has no `Debug`, so the password cannot reach a log line, and its buffers are wiped
//! when dropped. No answer has a place for a private key or the password (P-10).

use std::fmt;
use std::io::{self, Read, Write};

use zeroize::Zeroizing;

#[cfg(feature = "database")]
use crate::database::Error;

/// The largest request, in bytes. A longer one is refused unread.
pub const MAX_REQUEST: usize = 8 * 1024;
/// The largest answer, in bytes: a list of several hundred passkeys of one website.
pub const MAX_ANSWER: usize = 64 * 1024;
/// The longest password of the passkey file: the most the TPM seals (ADR-0035).
pub const MAX_PASSWORD: usize = 128;

/// The operation byte of [`Operation::List`].
const LIST: u8 = 1;
/// The operation byte of [`Operation::Create`].
const CREATE: u8 = 2;
/// The operation byte of [`Operation::Sign`].
const SIGN: u8 = 3;
/// The operation byte of [`Operation::Delete`].
const DELETE: u8 = 4;

/// The operation byte of [`Operation::SetUp`].
const SET_UP: u8 = 5;

/// The operation byte of [`Operation::ListAll`].
const LIST_ALL: u8 = 6;

/// The status byte of an answer that carries a result.
const DONE: u8 = 0;

/// The bit of a listed passkey's flag byte for [`Listed::backup_eligible`].
const ELIGIBLE: u8 = 1;
/// The bit of a listed passkey's flag byte for [`Listed::backup_state`].
const BACKED_UP: u8 = 2;

/// One request: the password that opens the passkey file, and what to do with it. It names no file:
/// the bridge serves one fixed path.
pub struct Request {
    /// The password, from 1 to [`MAX_PASSWORD`] bytes; wiped when dropped.
    pub password: Zeroizing<String>,
    /// What to do.
    pub operation: Operation,
}

/// What the Agent asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Make the passkey file with the password, or check that the password opens the one that is
    /// there (ADR-0021, amendment of 2026-12-23, point 4). It has no field of its own.
    SetUp,
    /// Name every passkey of the file that can sign, for the list the Agent keeps (ADR-0035, amendment
    /// of 2026-12-23). It has no field of its own.
    ListAll,
    /// Name the passkeys of a website that can sign.
    List {
        /// The website, such as `example.org`.
        relying_party: String,
    },
    /// Make a passkey and store it.
    Create {
        /// The website.
        relying_party: String,
        /// The website's number for the account.
        user_handle: Vec<u8>,
        /// The account name.
        user_name: String,
    },
    /// Sign a sign-in.
    Sign {
        /// The website.
        relying_party: String,
        /// Which passkey.
        credential_id: Vec<u8>,
        /// The authenticator data, which starts with the hash of the website's name.
        authenticator_data: Vec<u8>,
        /// The hash of the browser's client data.
        client_data_hash: [u8; 32],
    },
    /// Delete a passkey for good.
    Delete {
        /// The website.
        relying_party: String,
        /// Which passkey.
        credential_id: Vec<u8>,
    },
}

impl Operation {
    /// The operation's name for the journal. It says nothing about the website or the account.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::SetUp => "set-up",
            Self::ListAll => "list-all",
            Self::List { .. } => "list",
            Self::Create { .. } => "create",
            Self::Sign { .. } => "sign",
            Self::Delete { .. } => "delete",
        }
    }
}

/// A passkey as a list names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The number under which the website knows the passkey.
    pub credential_id: Vec<u8>,
    /// The website's number for the account; may be empty.
    pub user_handle: Vec<u8>,
    /// The account name.
    pub user_name: String,
    /// The `BE` flag of WebAuthn: the passkey may be copied.
    pub backup_eligible: bool,
    /// The `BS` flag of WebAuthn: the passkey is copied.
    pub backup_state: bool,
}

/// A passkey as the Agent's list names it: enough to answer "is there one?" and to let the person pick
/// among several (#708). It has no website and no key (`the_whole_list_holds_no_website_and_no_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The SHA-256 of the website's name.
    pub relying_party_hash: [u8; 32],
    /// The number under which the website knows the passkey.
    pub credential_id: Vec<u8>,
    /// The account name, as the website gave it; may be empty.
    pub user_name: String,
    /// When the passkey was made, in seconds since the Unix epoch; 0 when the file does not say.
    pub created_at: u64,
}

/// Why the bridge did nothing. Each value is its byte on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    /// The password does not open the file.
    WrongPassword = 1,
    /// The file has no such passkey for this website.
    NoSuchPasskey = 2,
    /// The request is malformed, or no website can make it.
    BadRequest = 3,
    /// There is no passkey file yet.
    NoFile = 4,
    /// The file holds something besides passkeys (P-79).
    NotOnlyPasskeys = 5,
    /// Anything else: a damaged file, one that cannot be written, or an answer that is too long.
    Failed = 6,
}

impl Refusal {
    /// The refusal whose byte is `byte`.
    fn of(byte: u8) -> Option<Self> {
        [
            Self::WrongPassword,
            Self::NoSuchPasskey,
            Self::BadRequest,
            Self::NoFile,
            Self::NotOnlyPasskeys,
            Self::Failed,
        ]
        .into_iter()
        .find(|refusal| *refusal as u8 == byte)
    }
}

#[cfg(feature = "database")]
impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        match error {
            Error::WrongPassword => Self::WrongPassword,
            Error::NoSuchPasskey => Self::NoSuchPasskey,
            Error::BadRequest => Self::BadRequest,
            Error::Read(io::ErrorKind::NotFound) => Self::NoFile,
            Error::NotOnlyPasskeys => Self::NotOnlyPasskeys,
            _ => Self::Failed,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongPassword => "the password does not open the passkey file",
            Self::NoSuchPasskey => "no such passkey for this website",
            Self::BadRequest => "the request is not valid",
            Self::NoFile => "there is no passkey file",
            Self::NotOnlyPasskeys => "the passkey file holds something besides passkeys",
            Self::Failed => "the passkey file cannot be used",
        })
    }
}

/// What the bridge answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The passkeys of the website, possibly none.
    Listed(Vec<Listed>),
    /// Every passkey of the file, possibly none.
    AllListed(Vec<Named>),
    /// The new passkey is in the file.
    Created {
        /// The number under which the website will ask for it.
        credential_id: Vec<u8>,
        /// The public key, uncompressed SEC 1: `0x04`, then 32 bytes X and 32 bytes Y.
        public_key: [u8; 65],
    },
    /// The signature, in the DER form that WebAuthn uses.
    Signed(Vec<u8>),
    /// The passkey is gone.
    Deleted,
    /// There is a passkey file, and the password opens it.
    Ready,
    /// Nothing was done.
    Refused(Refusal),
}

/// A cursor over a body.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The next byte.
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    /// The next two bytes as a number.
    fn number(&mut self) -> Option<usize> {
        Some(usize::from(u16::from_be_bytes([
            self.byte()?,
            self.byte()?,
        ])))
    }

    /// The next field.
    fn field(&mut self) -> Option<&'a [u8]> {
        let length = self.number()?;
        let (field, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(field)
    }

    /// The next field as text; `None` when it is not UTF-8.
    fn text(&mut self) -> Option<String> {
        std::str::from_utf8(self.field()?).ok().map(str::to_owned)
    }

    /// `value`, if every byte was taken.
    fn finished<T>(self, value: T) -> Option<T> {
        self.0.is_empty().then_some(value)
    }
}

/// Appends a field; `None` if it is over 65535 bytes.
fn put(body: &mut Vec<u8>, field: &[u8]) -> Option<()> {
    body.extend_from_slice(&u16::try_from(field.len()).ok()?.to_be_bytes());
    body.extend_from_slice(field);
    Some(())
}

/// The body of a request, wiped when dropped. `None` when it does not fit [`MAX_REQUEST`] or the
/// password is empty or longer than [`MAX_PASSWORD`].
///
/// The buffer has its full size before the password is written, so it never moves and leaves no
/// copy behind.
#[must_use]
pub fn encode_request(request: &Request) -> Option<Zeroizing<Vec<u8>>> {
    if !(1..=MAX_PASSWORD).contains(&request.password.len()) {
        return None;
    }
    let (operation, fields): (u8, Vec<&[u8]>) = match &request.operation {
        Operation::SetUp => (SET_UP, Vec::new()),
        Operation::ListAll => (LIST_ALL, Vec::new()),
        Operation::List { relying_party } => (LIST, vec![relying_party.as_bytes()]),
        Operation::Create {
            relying_party,
            user_handle,
            user_name,
        } => (
            CREATE,
            vec![relying_party.as_bytes(), user_handle, user_name.as_bytes()],
        ),
        Operation::Sign {
            relying_party,
            credential_id,
            authenticator_data,
            client_data_hash,
        } => (
            SIGN,
            vec![
                relying_party.as_bytes(),
                credential_id,
                authenticator_data,
                client_data_hash,
            ],
        ),
        Operation::Delete {
            relying_party,
            credential_id,
        } => (DELETE, vec![relying_party.as_bytes(), credential_id]),
    };
    let fields_length: usize = fields.iter().map(|field| 2 + field.len()).sum();
    let length = 1 + 2 + request.password.len() + fields_length;
    if length > MAX_REQUEST {
        return None;
    }
    let mut body = Zeroizing::new(Vec::with_capacity(length));
    body.push(operation);
    put(&mut body, request.password.as_bytes())?;
    for field in fields {
        put(&mut body, field)?;
    }
    Some(body)
}

/// The request in `body`; `None` for anything that is not exactly one request.
#[must_use]
pub fn decode_request(body: &[u8]) -> Option<Request> {
    let mut reader = Reader(body);
    let operation = reader.byte()?;
    let password = Zeroizing::new(reader.text()?);
    if !(1..=MAX_PASSWORD).contains(&password.len()) {
        return None;
    }
    let alone = match operation {
        SET_UP => Some(Operation::SetUp),
        LIST_ALL => Some(Operation::ListAll),
        _ => None,
    };
    if let Some(operation) = alone {
        return reader.finished(Request {
            password,
            operation,
        });
    }
    let relying_party = reader.text()?;
    let operation = match operation {
        LIST => Operation::List { relying_party },
        CREATE => Operation::Create {
            relying_party,
            user_handle: reader.field()?.to_vec(),
            user_name: reader.text()?,
        },
        SIGN => Operation::Sign {
            relying_party,
            credential_id: reader.field()?.to_vec(),
            authenticator_data: reader.field()?.to_vec(),
            client_data_hash: reader.field()?.try_into().ok()?,
        },
        DELETE => Operation::Delete {
            relying_party,
            credential_id: reader.field()?.to_vec(),
        },
        _ => return None,
    };
    reader.finished(Request {
        password,
        operation,
    })
}

/// The body of an answer; `None` when it does not fit [`MAX_ANSWER`].
#[must_use]
pub fn encode_answer(answer: &Answer) -> Option<Vec<u8>> {
    let mut body = vec![DONE];
    match answer {
        Answer::Refused(refusal) => body = vec![*refusal as u8],
        Answer::Listed(passkeys) => {
            body.push(LIST);
            body.extend_from_slice(&u16::try_from(passkeys.len()).ok()?.to_be_bytes());
            for passkey in passkeys {
                put(&mut body, &passkey.credential_id)?;
                put(&mut body, &passkey.user_handle)?;
                put(&mut body, passkey.user_name.as_bytes())?;
                let eligible = if passkey.backup_eligible { ELIGIBLE } else { 0 };
                let state = if passkey.backup_state { BACKED_UP } else { 0 };
                body.push(eligible | state);
            }
        }
        Answer::AllListed(passkeys) => {
            body.push(LIST_ALL);
            body.extend_from_slice(&u16::try_from(passkeys.len()).ok()?.to_be_bytes());
            for passkey in passkeys {
                body.extend_from_slice(&passkey.relying_party_hash);
                put(&mut body, &passkey.credential_id)?;
                put(&mut body, passkey.user_name.as_bytes())?;
                body.extend_from_slice(&passkey.created_at.to_be_bytes());
            }
        }
        Answer::Created {
            credential_id,
            public_key,
        } => {
            body.push(CREATE);
            put(&mut body, credential_id)?;
            body.extend_from_slice(public_key);
        }
        Answer::Signed(signature) => {
            body.push(SIGN);
            put(&mut body, signature)?;
        }
        Answer::Deleted => body.push(DELETE),
        Answer::Ready => body.push(SET_UP),
    }
    (body.len() <= MAX_ANSWER).then_some(body)
}

/// The answer in `body`; `None` for anything that is not exactly one answer. The caller checks that
/// it is an answer to what was asked.
#[must_use]
pub fn decode_answer(body: &[u8]) -> Option<Answer> {
    let mut reader = Reader(body);
    let status = reader.byte()?;
    if status != DONE {
        return reader.finished(Answer::Refused(Refusal::of(status)?));
    }
    let answer = match reader.byte()? {
        LIST => {
            let count = reader.number()?;
            let mut passkeys = Vec::new();
            for _ in 0..count {
                let credential_id = reader.field()?.to_vec();
                let user_handle = reader.field()?.to_vec();
                let user_name = reader.text()?;
                let flags = reader.byte()?;
                if flags > ELIGIBLE | BACKED_UP {
                    return None;
                }
                passkeys.push(Listed {
                    credential_id,
                    user_handle,
                    user_name,
                    backup_eligible: flags & ELIGIBLE != 0,
                    backup_state: flags & BACKED_UP != 0,
                });
            }
            Answer::Listed(passkeys)
        }
        LIST_ALL => {
            let count = reader.number()?;
            let mut passkeys = Vec::new();
            for _ in 0..count {
                let (hash, rest) = reader.0.split_first_chunk()?;
                reader.0 = rest;
                let credential_id = reader.field()?.to_vec();
                let user_name = reader.text()?;
                let (created_at, rest) = reader.0.split_first_chunk()?;
                reader.0 = rest;
                passkeys.push(Named {
                    relying_party_hash: *hash,
                    credential_id,
                    user_name,
                    created_at: u64::from_be_bytes(*created_at),
                });
            }
            Answer::AllListed(passkeys)
        }
        CREATE => {
            let credential_id = reader.field()?.to_vec();
            let (public_key, rest) = reader.0.split_first_chunk()?;
            reader.0 = rest;
            Answer::Created {
                credential_id,
                public_key: *public_key,
            }
        }
        SIGN => Answer::Signed(reader.field()?.to_vec()),
        DELETE => Answer::Deleted,
        SET_UP => Answer::Ready,
        _ => return None,
    };
    reader.finished(answer)
}

/// Reads one frame of at most `most` bytes, in a buffer that is wiped when dropped. `Ok(None)` for a
/// length of zero or over `most`; the body is then not read.
///
/// # Errors
/// The stream's error, and [`io::ErrorKind::UnexpectedEof`] for a frame that is cut short.
pub fn read_frame(stream: &mut impl Read, most: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if !(1..=most).contains(&length) {
        return Ok(None);
    }
    let mut body = Zeroizing::new(vec![0; length]);
    stream.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Writes one frame.
///
/// # Errors
/// The stream's error, and [`io::ErrorKind::InvalidInput`] for a body longer than a frame can say.
pub fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(body)
}
