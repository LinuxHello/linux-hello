//! What the Agent and the TPM provider say to each other over a local socket.
//!
//! In plain words: the Agent never touches the TPM, and the provider never sees a PIN. The Agent
//! stretches the PIN itself and sends the 32 stretched bytes; the provider turns a request into TPM
//! commands and answers with one status byte, plus the key blobs when it made or changed a key.
//! The blobs are the Agent's to store: only the TPM that made them can open them.
//!
//! A message is a frame: four bytes of length (big endian, at most [`MAX_FRAME`]) and the body. A
//! request body is one operation byte followed by its fields, each a two-byte length and the bytes.
//! There is one request per connection. Secrets (the authorisation values) live in [`Zeroizing`]
//! buffers on both sides, and no type here has a `Debug` that shows one.
//!
//! This module has no TPM code, so the Agent can use it (through [`crate::client`]) without linking
//! the TSS2 libraries.
//!
//! C4 component: `tpmProviderApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// The bytes of an authorisation value: what the PIN stretching produces.
pub const AUTH_BYTES: usize = 32;

/// The largest frame, in bytes. A request or response over it is refused unread.
pub const MAX_FRAME: usize = 8 * 1024;

/// The status of an answer: the request was done.
pub const STATUS_OK: u8 = 0;
/// The status of an answer to a verification: the PIN is wrong.
pub const STATUS_WRONG: u8 = 1;
/// The status of an answer: the TPM is in dictionary-attack lockout.
pub const STATUS_LOCKED: u8 = 2;
/// The status of an answer: anything else went wrong (no TPM, a damaged blob, a refused command).
pub const STATUS_FAILED: u8 = 3;

/// A root key as it is kept on disk: the two blobs that only the TPM that made them can open. They
/// are wrapped by the TPM, so printing them shows no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blobs {
    /// The public part, marshalled.
    pub public: Vec<u8>,
    /// The private part, wrapped by the TPM, marshalled.
    pub private: Vec<u8>,
}

/// The user's unlock index U and the keys around it (ADR-0029), kept by the Agent next to the root
/// key R: what the provider needs to use U again. That is K's blobs, U's handle, the digests of
/// U's two policy branches, and the digest of R's match branch. Nothing here is secret.
/// A changed field gives nothing: K's name and the two branch digests are part of U's policy, so
/// the TPM refuses a write made with another one, and the provider's `Tpm::window` refuses an index whose policy
/// is not the one these digests make (`an_unlock_index_of_another_shape_is_refused`). The match
/// branch's digest only lets a root key with exactly that policy load; making such a key needs
/// the PIN, since R's password is the PIN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unlock {
    /// The blobs of K, the PIN-proof key: a keyed-hash key under the storage primary whose
    /// password is the stretched PIN.
    pub key: Blobs,
    /// The handle of U in the TPM's non-volatile storage, from `0x0180_0000` to `0x01BF_FFFF`.
    pub index: u32,
    /// The digest of U's pin branch: `PolicyCommandCode(NV_Write)` and `PolicySecret(K)`.
    pub pin_branch: [u8; 32],
    /// The digest of U's lock branch: `PolicyCommandCode(NV_Write)`, `PolicyNvWritten(yes)` and
    /// `PolicySigned(A)`.
    pub lock_branch: [u8; 32],
    /// The digest of R's match branch, `PolicyNV(U == 1)` and `PolicySigned(A)`, when R was made
    /// with it (`Tpm::enrol_with_unlock` in the provider); `None` for a root key without a policy, which stays
    /// PIN-only (`a_root_key_without_the_match_branch_stays_pin_only`).
    pub match_branch: Option<[u8; 32]>,
}

/// An authorisation value, wiped when dropped.
pub type Auth = Zeroizing<[u8; AUTH_BYTES]>;

/// The longest password the TPM seals, in bytes: `MAX_SYM_DATA` of the TPM 2.0 specification, tried
/// in spike 0658.
pub const MAX_PASSWORD: usize = 128;

/// The password of the person's passkey file (ADR-0035), as it travels between the Agent and the
/// provider: from 1 to [`MAX_PASSWORD`] bytes, wiped when dropped. It has no `Debug` and no
/// `PartialEq`, so it cannot end up in a log line or a failed assertion.
pub struct Password(Zeroizing<Vec<u8>>);

impl Password {
    /// `bytes` as a password; `None` when they are none or more than [`MAX_PASSWORD`]
    /// (`a_password_of_no_bytes_or_more_than_128_is_refused`). What is refused is wiped too.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Option<Self> {
        (1..=MAX_PASSWORD)
            .contains(&bytes.len())
            .then_some(Self(bytes))
    }

    /// The bytes of the password.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// What the TPM says about its own dictionary-attack lockout: the limits it enforces on wrong
/// authorisations, for every key at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TpmLimits {
    /// How many wrong authorisations the TPM allows before it locks (`TPM2_PT_MAX_AUTH_FAIL`).
    pub max_tries: u32,
    /// Seconds after which one wrong authorisation stops counting (`TPM2_PT_LOCKOUT_INTERVAL`).
    pub interval_secs: u32,
    /// Seconds a lockout lasts (`TPM2_PT_LOCKOUT_RECOVERY`).
    pub recovery_secs: u32,
}

/// What the Agent asks.
pub enum Request {
    /// The TPM's own lockout limits. Changes nothing.
    Limits,
    /// Whether the root key in `blobs` loads in this TPM: [`STATUS_OK`] when it does,
    /// [`STATUS_WRONG`] when it does not (the TPM was cleared or replaced, or the blob is damaged).
    /// Needs no PIN and changes and counts nothing.
    Loads {
        /// The key.
        blobs: Blobs,
        /// Its unlock index, for a root key that may have the match branch of `unlock` as its policy
        /// (ADR-0029); `None` for a root key without a policy.
        unlock: Option<Unlock>,
    },
    /// Make a root key whose authorisation is `auth`.
    Enrol {
        /// The authorisation of the new key.
        auth: Auth,
    },
    /// Make the Agent's own key, A (ADR-0029, decision 4), whose password is `auth`; the answer
    /// carries its blobs. Needs no PIN and counts nothing.
    MakeAgentKey {
        /// The password of the new key: a random value the Agent keeps.
        auth: Auth,
    },
    /// Whether `auth` is the authorisation of the root key in `blobs`.
    Verify {
        /// The key.
        blobs: Blobs,
        /// The value to check.
        auth: Auth,
    },
    /// Change the authorisation of the root key in `blobs` from `old` to `new`.
    ChangeAuth {
        /// The key.
        blobs: Blobs,
        /// The current authorisation.
        old: Auth,
        /// The new authorisation.
        new: Auth,
    },
    /// The keyed hashes, made in the TPM with the user's history key, of each value in `inputs`
    /// (ADR-0021, amendment of 2026-12-04). The history key is loaded under the root key in
    /// `blobs` with `auth`, the current authorisation, so a wrong one gets no hashes and counts as a
    /// wrong PIN. Without `key` the provider first makes the history key under the root key.
    HistoryMacs {
        /// The root key.
        blobs: Blobs,
        /// The current authorisation of the root key.
        auth: Auth,
        /// The history key, when the record has one.
        key: Option<Blobs>,
        /// The stretched values to hash: one to [`MAX_HISTORY_INPUTS`].
        inputs: Vec<Auth>,
        /// The root key's unlock index, for a root key that may have the match branch of `unlock` as
        /// its policy (ADR-0029); `None` for a root key without a policy.
        unlock: Option<Unlock>,
    },
    /// Enrol with the match branch (ADR-0029, decision 1): make K and U, write 1 to U with `pin`,
    /// then the root key whose password is `pin` and whose policy is the match branch with the
    /// Agent's key `agent`. The answer is [`encode_enrolled`]'s, not a [`Response`].
    EnrolWithUnlock {
        /// The authorisation of the new root key and of K: the stretched PIN.
        pin: Auth,
        /// The Agent's key A.
        agent: Blobs,
        /// A's password.
        agent_auth: Auth,
    },
    /// Open the unlock window with the PIN: write 1 to U. [`STATUS_WRONG`] for a wrong PIN, which
    /// counts in the TPM's lockout.
    OpenWindow {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The stretched PIN.
        pin: Auth,
    },
    /// Close the unlock window: write 0 to U with A's signature over a fresh nonce. [`STATUS_OK`]
    /// also when U was not written since the last reboot, which is closed already.
    CloseWindow {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The Agent's key A.
        agent: Blobs,
        /// A's password.
        agent_auth: Auth,
    },
    /// Open the root key through the match branch, as a fingerprint or face match does.
    /// [`STATUS_OK`] when the TPM let it open, [`STATUS_WRONG`] when the window is not open.
    OpenByMatch {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The Agent's key A.
        agent: Blobs,
        /// A's password.
        agent_auth: Auth,
    },
    /// Change the PIN of a user enrolled with an unlock index: the password of the root key and of
    /// K, from `old` to `new`. The answer is [`encode_enrolled`]'s, with the new root key and the
    /// `Unlock` holding K's new blob.
    ChangePin {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The current authorisation.
        old: Auth,
        /// The new authorisation.
        new: Auth,
    },
    /// [`Request::Verify`] for a root key that may have the match branch of `unlock` as its policy.
    VerifyBound {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The value to check.
        auth: Auth,
    },
    /// Make a passkey key for the relying party whose id hash is `rp_id_hash`, under the root key
    /// opened with the PIN (#581). The answer is [`encode_credential`]'s, not a [`Response`].
    /// [`STATUS_WRONG`] for a wrong PIN, which counts in the TPM's lockout.
    MakeCredential {
        /// The root key.
        root: Blobs,
        /// Its unlock index, for a root key that may have the match branch as its policy.
        unlock: Option<Unlock>,
        /// The stretched PIN.
        pin: Auth,
        /// The user's site key H; without it the provider makes one and returns it.
        site_key: Option<Blobs>,
        /// The SHA-256 of the relying party's id.
        rp_id_hash: [u8; DIGEST_BYTES],
    },
    /// Sign `digest` with the passkey key `key` for the relying party whose id hash is
    /// `rp_id_hash`, under the root key opened with the PIN (#581). The answer is
    /// [`encode_signature`]'s. [`STATUS_WRONG`] for a wrong PIN, which counts in the TPM's lockout.
    SignWithCredential {
        /// The root key.
        root: Blobs,
        /// Its unlock index, for a root key that may have the match branch as its policy.
        unlock: Option<Unlock>,
        /// The stretched PIN.
        pin: Auth,
        /// The user's site key H.
        site_key: Blobs,
        /// The passkey key.
        key: Blobs,
        /// The SHA-256 of the relying party's id.
        rp_id_hash: [u8; DIGEST_BYTES],
        /// What to sign.
        digest: [u8; DIGEST_BYTES],
    },
    /// [`Request::MakeCredential`] with the root key opened through its match branch, as a
    /// fingerprint or face match does (#582). [`STATUS_WRONG`] when the window is not open; nothing
    /// counts in the TPM's lockout.
    MakeCredentialByMatch {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The Agent's key A.
        agent: Blobs,
        /// A's password.
        agent_auth: Auth,
        /// The user's site key H; without it the provider makes one and returns it.
        site_key: Option<Blobs>,
        /// The SHA-256 of the relying party's id.
        rp_id_hash: [u8; DIGEST_BYTES],
    },
    /// [`Request::SignWithCredential`] with the root key opened through its match branch (#582).
    /// [`STATUS_WRONG`] when the window is not open; nothing counts in the TPM's lockout.
    SignWithCredentialByMatch {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The Agent's key A.
        agent: Blobs,
        /// A's password.
        agent_auth: Auth,
        /// The user's site key H.
        site_key: Blobs,
        /// The passkey key.
        key: Blobs,
        /// The SHA-256 of the relying party's id.
        rp_id_hash: [u8; DIGEST_BYTES],
        /// What to sign.
        digest: [u8; DIGEST_BYTES],
    },
    /// Seal the password of the person's passkey file under the root key opened with the PIN
    /// (ADR-0035, amendment of 2026-12-22; #673). The answer carries the sealed copy as blobs, for
    /// the Agent to keep. [`STATUS_WRONG`] for a wrong PIN, which counts in the TPM's lockout.
    SealPassword {
        /// The root key.
        root: Blobs,
        /// Its unlock index, for a root key that may have the match branch as its policy.
        unlock: Option<Unlock>,
        /// The stretched PIN.
        pin: Auth,
        /// The password to seal.
        password: Password,
    },
    /// Give back the password sealed in `sealed`, with the root key opened with the PIN (#673). The
    /// answer is [`encode_password`]'s. [`STATUS_WRONG`] for a wrong PIN, which counts in the TPM's
    /// lockout.
    UnsealPassword {
        /// The root key.
        root: Blobs,
        /// Its unlock index, for a root key that may have the match branch as its policy.
        unlock: Option<Unlock>,
        /// The stretched PIN.
        pin: Auth,
        /// The sealed copy.
        sealed: Blobs,
    },
    /// [`Request::UnsealPassword`] with the root key opened through its match branch, as a
    /// fingerprint or face match does (#673). [`STATUS_WRONG`] when the window is not open; nothing
    /// counts in the TPM's lockout.
    UnsealPasswordByMatch {
        /// The root key.
        root: Blobs,
        /// Its unlock index.
        unlock: Unlock,
        /// The Agent's key A.
        agent: Blobs,
        /// A's password.
        agent_auth: Auth,
        /// The sealed copy.
        sealed: Blobs,
    },
}

/// A passkey key as it goes back over the socket: the answer to [`Request::MakeCredential`] and
/// [`Request::MakeCredentialByMatch`]. Nothing here is secret: the blobs are wrapped by the TPM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadeCredential {
    /// The user's site key H: the one sent, or the one made for this request.
    pub site_key: Blobs,
    /// The passkey key.
    pub key: Blobs,
    /// The passkey key's public point, uncompressed: `0x04`, then x and y, 32 bytes each.
    pub public: [u8; 65],
}

/// The most values one [`Request::HistoryMacs`] hashes: the new PIN and the one it replaces.
pub const MAX_HISTORY_INPUTS: usize = 2;

/// What the provider answers.
pub struct Response {
    /// One of the `STATUS_` values.
    pub status: u8,
    /// The blobs of a key that was made or changed, when the status is [`STATUS_OK`]; for
    /// [`Request::HistoryMacs`], the history key.
    pub blobs: Option<Blobs>,
    /// The keyed hashes of a [`Request::HistoryMacs`], in the order of its inputs; empty otherwise.
    /// They come with `blobs` and never without.
    pub macs: Vec<[u8; AUTH_BYTES]>,
}

/// The operation byte of [`Request::Enrol`].
const OP_ENROL: u8 = 1;
/// The operation byte of [`Request::Verify`].
const OP_VERIFY: u8 = 2;
/// The operation byte of [`Request::ChangeAuth`].
const OP_CHANGE_AUTH: u8 = 3;
/// The operation byte of [`Request::Limits`].
const OP_LIMITS: u8 = 4;
/// The operation byte of [`Request::Loads`].
const OP_LOADS: u8 = 5;
/// The operation byte of [`Request::HistoryMacs`].
const OP_HISTORY_MACS: u8 = 6;
/// The operation byte of [`Request::MakeAgentKey`].
const OP_MAKE_AGENT_KEY: u8 = 7;
/// The operation byte of [`Request::EnrolWithUnlock`].
const OP_ENROL_WITH_UNLOCK: u8 = 8;
/// The operation byte of [`Request::OpenWindow`].
const OP_OPEN_WINDOW: u8 = 9;
/// The operation byte of [`Request::CloseWindow`].
const OP_CLOSE_WINDOW: u8 = 10;
/// The operation byte of [`Request::OpenByMatch`].
const OP_OPEN_BY_MATCH: u8 = 11;
/// The operation byte of [`Request::VerifyBound`].
const OP_VERIFY_BOUND: u8 = 12;
/// The operation byte of [`Request::ChangePin`].
const OP_CHANGE_PIN: u8 = 13;
/// The operation byte of [`Request::Loads`] with an unlock index: the request of [`OP_LOADS`], then
/// the index. A request without one keeps [`OP_LOADS`] and its earlier form.
const OP_LOADS_BOUND: u8 = 14;
/// The operation byte of [`Request::HistoryMacs`] with an unlock index: the request of
/// [`OP_HISTORY_MACS`], then the index.
const OP_HISTORY_MACS_BOUND: u8 = 15;
/// The operation byte of [`Request::MakeCredential`].
const OP_MAKE_CREDENTIAL: u8 = 16;
/// The operation byte of [`Request::SignWithCredential`].
const OP_SIGN_WITH_CREDENTIAL: u8 = 17;
/// The operation byte of [`Request::MakeCredentialByMatch`].
const OP_MAKE_CREDENTIAL_BY_MATCH: u8 = 18;
/// The operation byte of [`Request::SignWithCredentialByMatch`].
const OP_SIGN_WITH_CREDENTIAL_BY_MATCH: u8 = 19;
/// The operation byte of [`Request::SealPassword`].
const OP_SEAL_PASSWORD: u8 = 20;
/// The operation byte of [`Request::UnsealPassword`].
const OP_UNSEAL_PASSWORD: u8 = 21;
/// The operation byte of [`Request::UnsealPasswordByMatch`].
const OP_UNSEAL_PASSWORD_BY_MATCH: u8 = 22;

/// The bytes of a passkey key's public point: `0x04`, then x and y.
const POINT_BYTES: usize = 65;
/// The bytes of a passkey signature: r and s, 32 bytes each.
const SIGNATURE_BYTES: usize = 64;

/// The bytes of a policy digest in an [`Unlock`]: SHA-256.
const DIGEST_BYTES: usize = 32;

/// A cursor over a body: takes length-prefixed fields and says when there are none left.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The next byte.
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    /// The next field: a two-byte length and that many bytes.
    fn field(&mut self) -> Option<&'a [u8]> {
        let length = usize::from(u16::from_be_bytes([*self.0.first()?, *self.0.get(1)?]));
        let field = self.0.get(2..2 + length)?;
        self.0 = &self.0[2 + length..];
        Some(field)
    }

    /// The next field as an authorisation value; it must be exactly [`AUTH_BYTES`] long.
    fn auth(&mut self) -> Option<Auth> {
        let bytes: [u8; AUTH_BYTES] = self.field()?.try_into().ok()?;
        Some(Zeroizing::new(bytes))
    }

    /// The next field as a password; it must have from 1 to [`MAX_PASSWORD`] bytes.
    fn password(&mut self) -> Option<Password> {
        Password::new(Zeroizing::new(self.field()?.to_vec()))
    }

    /// The next two fields as the blobs of a key.
    fn blobs(&mut self) -> Option<Blobs> {
        Some(Blobs {
            public: self.field()?.to_vec(),
            private: self.field()?.to_vec(),
        })
    }

    /// The next field as a policy digest; it must be exactly [`DIGEST_BYTES`] long.
    fn digest(&mut self) -> Option<[u8; DIGEST_BYTES]> {
        self.field()?.try_into().ok()
    }

    /// The next fields as an [`Unlock`]: K's blobs, U's handle as a four-byte field (big endian),
    /// the two branch digests, then a byte 0 (no match branch) or 1 followed by its digest.
    fn unlock(&mut self) -> Option<Unlock> {
        let key = self.blobs()?;
        let index = u32::from_be_bytes(self.field()?.try_into().ok()?);
        let pin_branch = self.digest()?;
        let lock_branch = self.digest()?;
        let match_branch = match self.byte()? {
            0 => None,
            1 => Some(self.digest()?),
            _ => return None,
        };
        Some(Unlock {
            key,
            index,
            pin_branch,
            lock_branch,
            match_branch,
        })
    }

    /// An optional value: a byte 0 (absent) or 1 followed by what `read` takes. `None` for any other
    /// marker or a value that does not read; `Some(None)` when it is absent.
    fn optional<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.byte()? {
            0 => Some(None),
            1 => read(self).map(Some),
            _ => None,
        }
    }

    /// A count byte from 1 to `max`.
    fn count(&mut self, max: usize) -> Option<usize> {
        let count = usize::from(self.byte()?);
        (1..=max).contains(&count).then_some(count)
    }

    /// Whether every byte was taken.
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// Appends a length-prefixed field; `None` if it is over 65535 bytes.
fn put(body: &mut Vec<u8>, field: &[u8]) -> Option<()> {
    body.extend_from_slice(&u16::try_from(field.len()).ok()?.to_be_bytes());
    body.extend_from_slice(field);
    Some(())
}

/// Appends `unlock` as [`Reader::unlock`] reads it; `None` if a blob is over 65535 bytes.
fn put_unlock(body: &mut Vec<u8>, unlock: &Unlock) -> Option<()> {
    put(body, &unlock.key.public)?;
    put(body, &unlock.key.private)?;
    put(body, &unlock.index.to_be_bytes())?;
    put(body, &unlock.pin_branch)?;
    put(body, &unlock.lock_branch)?;
    match &unlock.match_branch {
        Some(branch) => {
            body.push(1);
            put(body, branch)
        }
        None => {
            body.push(0);
            Some(())
        }
    }
}

/// The number of bytes [`put_unlock`] writes for `unlock`.
fn unlock_length(unlock: &Unlock) -> usize {
    let field = |length: usize| 2 + length;
    field(unlock.key.public.len())
        + field(unlock.key.private.len())
        + field(4)
        + 2 * field(DIGEST_BYTES)
        + 1
        + unlock.match_branch.map_or(0, |_| field(DIGEST_BYTES))
}

/// Appends the two fields of `blobs`; `None` if one is over 65535 bytes.
fn put_blobs(body: &mut Vec<u8>, blobs: &Blobs) -> Option<()> {
    put(body, &blobs.public)?;
    put(body, &blobs.private)
}

/// Appends an optional unlock index as [`Reader::optional`] reads it.
fn put_optional_unlock(body: &mut Vec<u8>, unlock: Option<&Unlock>) -> Option<()> {
    match unlock {
        Some(unlock) => {
            body.push(1);
            put_unlock(body, unlock)
        }
        None => {
            body.push(0);
            Some(())
        }
    }
}

/// Appends optional blobs as [`Reader::optional`] reads them.
fn put_optional_blobs(body: &mut Vec<u8>, blobs: Option<&Blobs>) -> Option<()> {
    match blobs {
        Some(blobs) => {
            body.push(1);
            put_blobs(body, blobs)
        }
        None => {
            body.push(0);
            Some(())
        }
    }
}

/// The number of bytes [`encode_request`] writes for `request`: the operation byte, and each field
/// with its two-byte length.
fn request_length(request: &Request) -> usize {
    let field = |bytes: &[u8]| 2 + bytes.len();
    let blobs = |blobs: &Blobs| field(&blobs.public) + field(&blobs.private);
    let optional_unlock = |unlock: &Option<Unlock>| 1 + unlock.as_ref().map_or(0, unlock_length);
    let optional_blobs = |key: &Option<Blobs>| 1 + key.as_ref().map_or(0, blobs);
    let hash = field(&[0; DIGEST_BYTES]);
    let secret = field(&[0; AUTH_BYTES]);
    1 + match request {
        Request::MakeCredential {
            root,
            unlock,
            site_key,
            ..
        } => blobs(root) + optional_unlock(unlock) + secret + optional_blobs(site_key) + hash,
        Request::SignWithCredential {
            root,
            unlock,
            site_key,
            key,
            ..
        } => {
            blobs(root) + optional_unlock(unlock) + secret + blobs(site_key) + blobs(key) + 2 * hash
        }
        Request::MakeCredentialByMatch {
            root,
            unlock,
            agent,
            site_key,
            ..
        } => {
            blobs(root)
                + unlock_length(unlock)
                + blobs(agent)
                + secret
                + optional_blobs(site_key)
                + hash
        }
        Request::SignWithCredentialByMatch {
            root,
            unlock,
            agent,
            site_key,
            key,
            ..
        } => {
            blobs(root)
                + unlock_length(unlock)
                + blobs(agent)
                + secret
                + blobs(site_key)
                + blobs(key)
                + 2 * hash
        }
        Request::SealPassword {
            root,
            unlock,
            password,
            ..
        } => blobs(root) + optional_unlock(unlock) + secret + field(password.as_bytes()),
        Request::UnsealPassword {
            root,
            unlock,
            sealed,
            ..
        } => blobs(root) + optional_unlock(unlock) + secret + blobs(sealed),
        Request::UnsealPasswordByMatch {
            root,
            unlock,
            agent,
            sealed,
            ..
        } => blobs(root) + unlock_length(unlock) + blobs(agent) + secret + blobs(sealed),
        Request::Limits => 0,
        Request::Loads { blobs, unlock } => {
            field(&blobs.public) + field(&blobs.private) + unlock.as_ref().map_or(0, unlock_length)
        }
        Request::Enrol { .. } | Request::MakeAgentKey { .. } => field(&[0; AUTH_BYTES]),
        Request::Verify { blobs, .. } => {
            field(&blobs.public) + field(&blobs.private) + field(&[0; AUTH_BYTES])
        }
        Request::ChangeAuth { blobs, .. } => {
            field(&blobs.public) + field(&blobs.private) + 2 * field(&[0; AUTH_BYTES])
        }
        Request::HistoryMacs {
            blobs,
            key,
            inputs,
            unlock,
            ..
        } => {
            unlock.as_ref().map_or(0, unlock_length)
                + field(&blobs.public)
                + field(&blobs.private)
                + field(&[0; AUTH_BYTES])
                + 1
                + key
                    .as_ref()
                    .map_or(0, |key| field(&key.public) + field(&key.private))
                + 1
                + inputs.len() * field(&[0; AUTH_BYTES])
        }
        Request::EnrolWithUnlock { agent, .. } => {
            2 * field(&[0; AUTH_BYTES]) + field(&agent.public) + field(&agent.private)
        }
        Request::OpenWindow { root, unlock, .. } | Request::VerifyBound { root, unlock, .. } => {
            field(&root.public)
                + field(&root.private)
                + unlock_length(unlock)
                + field(&[0; AUTH_BYTES])
        }
        Request::ChangePin { root, unlock, .. } => {
            field(&root.public)
                + field(&root.private)
                + unlock_length(unlock)
                + 2 * field(&[0; AUTH_BYTES])
        }
        Request::CloseWindow {
            root,
            unlock,
            agent,
            ..
        }
        | Request::OpenByMatch {
            root,
            unlock,
            agent,
            ..
        } => {
            field(&root.public)
                + field(&root.private)
                + unlock_length(unlock)
                + field(&agent.public)
                + field(&agent.private)
                + field(&[0; AUTH_BYTES])
        }
    }
}

/// The body of a request, in a buffer that is wiped when dropped. `None` if a field is too long.
///
/// The buffer is sized for the whole request before anything is written, so it never grows: growing
/// would leave a copy of the authorisation values in memory the allocator has taken back, which
/// nobody wipes (`a_request_holding_an_auth_value_is_built_without_growing_its_buffer`, R-28, #370).
pub fn encode_request(request: &Request) -> Option<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(Vec::with_capacity(request_length(request)));
    match request {
        Request::Limits => body.push(OP_LIMITS),
        Request::Loads { blobs, unlock } => {
            body.push(if unlock.is_some() {
                OP_LOADS_BOUND
            } else {
                OP_LOADS
            });
            put(&mut body, &blobs.public)?;
            put(&mut body, &blobs.private)?;
            if let Some(unlock) = unlock {
                put_unlock(&mut body, unlock)?;
            }
        }
        Request::Enrol { auth } => {
            body.push(OP_ENROL);
            put(&mut body, &**auth)?;
        }
        Request::MakeAgentKey { auth } => {
            body.push(OP_MAKE_AGENT_KEY);
            put(&mut body, &**auth)?;
        }
        Request::Verify { blobs, auth } => {
            body.push(OP_VERIFY);
            put(&mut body, &blobs.public)?;
            put(&mut body, &blobs.private)?;
            put(&mut body, &**auth)?;
        }
        Request::ChangeAuth { blobs, old, new } => {
            body.push(OP_CHANGE_AUTH);
            put(&mut body, &blobs.public)?;
            put(&mut body, &blobs.private)?;
            put(&mut body, &**old)?;
            put(&mut body, &**new)?;
        }
        Request::HistoryMacs {
            blobs,
            auth,
            key,
            inputs,
            unlock,
        } => {
            if inputs.is_empty() || inputs.len() > MAX_HISTORY_INPUTS {
                return None;
            }
            body.push(if unlock.is_some() {
                OP_HISTORY_MACS_BOUND
            } else {
                OP_HISTORY_MACS
            });
            put(&mut body, &blobs.public)?;
            put(&mut body, &blobs.private)?;
            put(&mut body, &**auth)?;
            match key {
                Some(key) => {
                    body.push(1);
                    put(&mut body, &key.public)?;
                    put(&mut body, &key.private)?;
                }
                None => body.push(0),
            }
            body.push(u8::try_from(inputs.len()).ok()?);
            for input in inputs {
                put(&mut body, &**input)?;
            }
            if let Some(unlock) = unlock {
                put_unlock(&mut body, unlock)?;
            }
        }
        Request::EnrolWithUnlock {
            pin,
            agent,
            agent_auth,
        } => {
            body.push(OP_ENROL_WITH_UNLOCK);
            put(&mut body, &**pin)?;
            put(&mut body, &agent.public)?;
            put(&mut body, &agent.private)?;
            put(&mut body, &**agent_auth)?;
        }
        Request::OpenWindow { root, unlock, pin } => {
            body.push(OP_OPEN_WINDOW);
            put(&mut body, &root.public)?;
            put(&mut body, &root.private)?;
            put_unlock(&mut body, unlock)?;
            put(&mut body, &**pin)?;
        }
        Request::ChangePin {
            root,
            unlock,
            old,
            new,
        } => {
            body.push(OP_CHANGE_PIN);
            put(&mut body, &root.public)?;
            put(&mut body, &root.private)?;
            put_unlock(&mut body, unlock)?;
            put(&mut body, &**old)?;
            put(&mut body, &**new)?;
        }
        Request::VerifyBound { root, unlock, auth } => {
            body.push(OP_VERIFY_BOUND);
            put(&mut body, &root.public)?;
            put(&mut body, &root.private)?;
            put_unlock(&mut body, unlock)?;
            put(&mut body, &**auth)?;
        }
        Request::CloseWindow {
            root,
            unlock,
            agent,
            agent_auth,
        }
        | Request::OpenByMatch {
            root,
            unlock,
            agent,
            agent_auth,
        } => {
            body.push(if matches!(request, Request::CloseWindow { .. }) {
                OP_CLOSE_WINDOW
            } else {
                OP_OPEN_BY_MATCH
            });
            put(&mut body, &root.public)?;
            put(&mut body, &root.private)?;
            put_unlock(&mut body, unlock)?;
            put(&mut body, &agent.public)?;
            put(&mut body, &agent.private)?;
            put(&mut body, &**agent_auth)?;
        }
        Request::MakeCredential {
            root,
            unlock,
            pin,
            site_key,
            rp_id_hash,
        } => {
            body.push(OP_MAKE_CREDENTIAL);
            put_blobs(&mut body, root)?;
            put_optional_unlock(&mut body, unlock.as_ref())?;
            put(&mut body, &**pin)?;
            put_optional_blobs(&mut body, site_key.as_ref())?;
            put(&mut body, rp_id_hash)?;
        }
        Request::SignWithCredential {
            root,
            unlock,
            pin,
            site_key,
            key,
            rp_id_hash,
            digest,
        } => {
            body.push(OP_SIGN_WITH_CREDENTIAL);
            put_blobs(&mut body, root)?;
            put_optional_unlock(&mut body, unlock.as_ref())?;
            put(&mut body, &**pin)?;
            put_blobs(&mut body, site_key)?;
            put_blobs(&mut body, key)?;
            put(&mut body, rp_id_hash)?;
            put(&mut body, digest)?;
        }
        Request::MakeCredentialByMatch {
            root,
            unlock,
            agent,
            agent_auth,
            site_key,
            rp_id_hash,
        } => {
            body.push(OP_MAKE_CREDENTIAL_BY_MATCH);
            put_blobs(&mut body, root)?;
            put_unlock(&mut body, unlock)?;
            put_blobs(&mut body, agent)?;
            put(&mut body, &**agent_auth)?;
            put_optional_blobs(&mut body, site_key.as_ref())?;
            put(&mut body, rp_id_hash)?;
        }
        Request::SignWithCredentialByMatch {
            root,
            unlock,
            agent,
            agent_auth,
            site_key,
            key,
            rp_id_hash,
            digest,
        } => {
            body.push(OP_SIGN_WITH_CREDENTIAL_BY_MATCH);
            put_blobs(&mut body, root)?;
            put_unlock(&mut body, unlock)?;
            put_blobs(&mut body, agent)?;
            put(&mut body, &**agent_auth)?;
            put_blobs(&mut body, site_key)?;
            put_blobs(&mut body, key)?;
            put(&mut body, rp_id_hash)?;
            put(&mut body, digest)?;
        }
        Request::SealPassword {
            root,
            unlock,
            pin,
            password,
        } => {
            body.push(OP_SEAL_PASSWORD);
            put_blobs(&mut body, root)?;
            put_optional_unlock(&mut body, unlock.as_ref())?;
            put(&mut body, &**pin)?;
            put(&mut body, password.as_bytes())?;
        }
        Request::UnsealPassword {
            root,
            unlock,
            pin,
            sealed,
        } => {
            body.push(OP_UNSEAL_PASSWORD);
            put_blobs(&mut body, root)?;
            put_optional_unlock(&mut body, unlock.as_ref())?;
            put(&mut body, &**pin)?;
            put_blobs(&mut body, sealed)?;
        }
        Request::UnsealPasswordByMatch {
            root,
            unlock,
            agent,
            agent_auth,
            sealed,
        } => {
            body.push(OP_UNSEAL_PASSWORD_BY_MATCH);
            put_blobs(&mut body, root)?;
            put_unlock(&mut body, unlock)?;
            put_blobs(&mut body, agent)?;
            put(&mut body, &**agent_auth)?;
            put_blobs(&mut body, sealed)?;
        }
    }
    Some(body)
}

/// The request in `body`, or `None` for anything that is not exactly one well-formed request: an
/// unknown operation, a field of the wrong length, a missing field or bytes left over.
pub fn decode_request(body: &[u8]) -> Option<Request> {
    let mut reader = Reader(body);
    let request = match reader.byte()? {
        OP_LIMITS => Request::Limits,
        op @ (OP_LOADS | OP_LOADS_BOUND) => Request::Loads {
            blobs: reader.blobs()?,
            unlock: if op == OP_LOADS_BOUND {
                Some(reader.unlock()?)
            } else {
                None
            },
        },
        OP_ENROL => Request::Enrol {
            auth: reader.auth()?,
        },
        OP_MAKE_AGENT_KEY => Request::MakeAgentKey {
            auth: reader.auth()?,
        },
        OP_VERIFY => Request::Verify {
            blobs: reader.blobs()?,
            auth: reader.auth()?,
        },
        OP_CHANGE_AUTH => Request::ChangeAuth {
            blobs: reader.blobs()?,
            old: reader.auth()?,
            new: reader.auth()?,
        },
        op @ (OP_HISTORY_MACS | OP_HISTORY_MACS_BOUND) => {
            let blobs = reader.blobs()?;
            let auth = reader.auth()?;
            let key = match reader.byte()? {
                0 => None,
                1 => Some(reader.blobs()?),
                _ => return None,
            };
            let count = reader.count(MAX_HISTORY_INPUTS)?;
            let inputs = (0..count)
                .map(|_| reader.auth())
                .collect::<Option<Vec<_>>>()?;
            let unlock = if op == OP_HISTORY_MACS_BOUND {
                Some(reader.unlock()?)
            } else {
                None
            };
            Request::HistoryMacs {
                blobs,
                auth,
                key,
                inputs,
                unlock,
            }
        }
        OP_ENROL_WITH_UNLOCK => Request::EnrolWithUnlock {
            pin: reader.auth()?,
            agent: reader.blobs()?,
            agent_auth: reader.auth()?,
        },
        OP_OPEN_WINDOW => Request::OpenWindow {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            pin: reader.auth()?,
        },
        OP_CHANGE_PIN => Request::ChangePin {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            old: reader.auth()?,
            new: reader.auth()?,
        },
        OP_VERIFY_BOUND => Request::VerifyBound {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            auth: reader.auth()?,
        },
        OP_CLOSE_WINDOW => Request::CloseWindow {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            agent: reader.blobs()?,
            agent_auth: reader.auth()?,
        },
        OP_OPEN_BY_MATCH => Request::OpenByMatch {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            agent: reader.blobs()?,
            agent_auth: reader.auth()?,
        },
        OP_MAKE_CREDENTIAL => Request::MakeCredential {
            root: reader.blobs()?,
            unlock: reader.optional(Reader::unlock)?,
            pin: reader.auth()?,
            site_key: reader.optional(Reader::blobs)?,
            rp_id_hash: reader.digest()?,
        },
        OP_SIGN_WITH_CREDENTIAL => Request::SignWithCredential {
            root: reader.blobs()?,
            unlock: reader.optional(Reader::unlock)?,
            pin: reader.auth()?,
            site_key: reader.blobs()?,
            key: reader.blobs()?,
            rp_id_hash: reader.digest()?,
            digest: reader.digest()?,
        },
        OP_MAKE_CREDENTIAL_BY_MATCH => Request::MakeCredentialByMatch {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            agent: reader.blobs()?,
            agent_auth: reader.auth()?,
            site_key: reader.optional(Reader::blobs)?,
            rp_id_hash: reader.digest()?,
        },
        OP_SIGN_WITH_CREDENTIAL_BY_MATCH => Request::SignWithCredentialByMatch {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            agent: reader.blobs()?,
            agent_auth: reader.auth()?,
            site_key: reader.blobs()?,
            key: reader.blobs()?,
            rp_id_hash: reader.digest()?,
            digest: reader.digest()?,
        },
        OP_SEAL_PASSWORD => Request::SealPassword {
            root: reader.blobs()?,
            unlock: reader.optional(Reader::unlock)?,
            pin: reader.auth()?,
            password: reader.password()?,
        },
        OP_UNSEAL_PASSWORD => Request::UnsealPassword {
            root: reader.blobs()?,
            unlock: reader.optional(Reader::unlock)?,
            pin: reader.auth()?,
            sealed: reader.blobs()?,
        },
        OP_UNSEAL_PASSWORD_BY_MATCH => Request::UnsealPasswordByMatch {
            root: reader.blobs()?,
            unlock: reader.unlock()?,
            agent: reader.blobs()?,
            agent_auth: reader.auth()?,
            sealed: reader.blobs()?,
        },
        _ => return None,
    };
    reader.done().then_some(request)
}

/// The body of a response.
pub fn encode_response(response: &Response) -> Option<Vec<u8>> {
    let mut body = vec![response.status];
    if let Some(blobs) = &response.blobs {
        put(&mut body, &blobs.public)?;
        put(&mut body, &blobs.private)?;
        if !response.macs.is_empty() {
            if response.macs.len() > MAX_HISTORY_INPUTS {
                return None;
            }
            body.push(u8::try_from(response.macs.len()).ok()?);
            for mac in &response.macs {
                put(&mut body, mac)?;
            }
        }
    } else if !response.macs.is_empty() {
        return None;
    }
    Some(body)
}

/// The response in `body`: a status, blobs when there are bytes after it, and after the blobs a
/// count and that many keyed hashes when there are bytes after them. `None` for anything else.
pub fn decode_response(body: &[u8]) -> Option<Response> {
    let mut reader = Reader(body);
    let status = reader.byte()?;
    if status > STATUS_FAILED {
        return None;
    }
    let blobs = if reader.done() {
        None
    } else {
        Some(reader.blobs()?)
    };
    let mut macs = Vec::new();
    if !reader.done() {
        for _ in 0..reader.count(MAX_HISTORY_INPUTS)? {
            macs.push(reader.field()?.try_into().ok()?);
        }
    }
    reader.done().then_some(Response {
        status,
        blobs,
        macs,
    })
}

/// The body of an answer to [`Request::EnrolWithUnlock`] or [`Request::ChangePin`] that made or
/// changed a key: [`STATUS_OK`], the root key's blobs and the [`Unlock`]. A refusal is the status byte alone. `None` if a blob is over
/// 65535 bytes.
pub fn encode_enrolled(root: &Blobs, unlock: &Unlock) -> Option<Vec<u8>> {
    let mut body = vec![STATUS_OK];
    put(&mut body, &root.public)?;
    put(&mut body, &root.private)?;
    put_unlock(&mut body, unlock)?;
    Some(body)
}

/// The answer to [`Request::EnrolWithUnlock`] or [`Request::ChangePin`] in `body`: the root key and its [`Unlock`], or the
/// status when it is a refusal. `None` for anything that is not exactly one such answer.
pub fn decode_enrolled(body: &[u8]) -> Option<Result<(Blobs, Unlock), u8>> {
    match body {
        [status @ (STATUS_WRONG | STATUS_LOCKED | STATUS_FAILED)] => Some(Err(*status)),
        [STATUS_OK, ..] => {
            let mut reader = Reader(&body[1..]);
            let root = reader.blobs()?;
            let unlock = reader.unlock()?;
            reader.done().then_some(Ok((root, unlock)))
        }
        _ => None,
    }
}

/// The body of an answer to [`Request::MakeCredential`] or [`Request::MakeCredentialByMatch`] that
/// made a passkey key: [`STATUS_OK`], the site key's blobs, the passkey key's blobs and its public
/// point as one field. A refusal is the status byte alone. `None` if a blob is over 65535 bytes.
pub fn encode_credential(made: &MadeCredential) -> Option<Vec<u8>> {
    let mut body = vec![STATUS_OK];
    put_blobs(&mut body, &made.site_key)?;
    put_blobs(&mut body, &made.key)?;
    put(&mut body, &made.public)?;
    Some(body)
}

/// The answer to [`Request::MakeCredential`] or [`Request::MakeCredentialByMatch`] in `body`: the
/// made key, or the status when it is a refusal. `None` for anything that is not exactly one such
/// answer.
pub fn decode_credential(body: &[u8]) -> Option<Result<MadeCredential, u8>> {
    match body {
        [status @ (STATUS_WRONG | STATUS_LOCKED | STATUS_FAILED)] => Some(Err(*status)),
        [STATUS_OK, rest @ ..] => {
            let mut reader = Reader(rest);
            let site_key = reader.blobs()?;
            let key = reader.blobs()?;
            let public: [u8; POINT_BYTES] = reader.field()?.try_into().ok()?;
            reader.done().then_some(Ok(MadeCredential {
                site_key,
                key,
                public,
            }))
        }
        _ => None,
    }
}

/// The body of an answer to [`Request::SignWithCredential`] or
/// [`Request::SignWithCredentialByMatch`] that signed: [`STATUS_OK`] and `r || s` as one field.
pub fn encode_signature(signature: &[u8; SIGNATURE_BYTES]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + 2 + SIGNATURE_BYTES);
    body.push(STATUS_OK);
    // A field of 64 bytes always fits its two-byte length.
    let _ = put(&mut body, signature);
    body
}

/// The answer to [`Request::SignWithCredential`] or [`Request::SignWithCredentialByMatch`] in
/// `body`: the signature, or the status when it is a refusal. `None` for anything that is not
/// exactly one such answer.
pub fn decode_signature(body: &[u8]) -> Option<Result<[u8; SIGNATURE_BYTES], u8>> {
    match body {
        [status @ (STATUS_WRONG | STATUS_LOCKED | STATUS_FAILED)] => Some(Err(*status)),
        [STATUS_OK, rest @ ..] => {
            let mut reader = Reader(rest);
            let signature = reader.field()?.try_into().ok()?;
            reader.done().then_some(Ok(signature))
        }
        _ => None,
    }
}

/// The body of an answer to [`Request::UnsealPassword`] or [`Request::UnsealPasswordByMatch`] that
/// gave the password back: [`STATUS_OK`] and the password as one field, in a buffer that is sized
/// before anything is written, so that it never moves, and is wiped when dropped.
pub fn encode_password(password: &Password) -> Zeroizing<Vec<u8>> {
    let bytes = password.as_bytes();
    let mut body = Zeroizing::new(Vec::with_capacity(1 + 2 + bytes.len()));
    body.push(STATUS_OK);
    // A field of at most `MAX_PASSWORD` bytes always fits its two-byte length.
    let _ = put(&mut body, bytes);
    body
}

/// The answer to [`Request::UnsealPassword`] or [`Request::UnsealPasswordByMatch`] in `body`: the
/// password, or the status when it is a refusal. `None` for anything that is not exactly one such
/// answer.
pub fn decode_password(body: &[u8]) -> Option<Result<Password, u8>> {
    match body {
        [status @ (STATUS_WRONG | STATUS_LOCKED | STATUS_FAILED)] => Some(Err(*status)),
        [STATUS_OK, rest @ ..] => {
            let mut reader = Reader(rest);
            let password = reader.password()?;
            reader.done().then_some(Ok(password))
        }
        _ => None,
    }
}

/// The body of an answer to [`Request::Limits`]: [`STATUS_OK`] and the three numbers, four bytes each.
pub fn encode_limits(limits: &TpmLimits) -> Vec<u8> {
    let mut body = vec![STATUS_OK];
    for number in [limits.max_tries, limits.interval_secs, limits.recovery_secs] {
        body.extend_from_slice(&number.to_be_bytes());
    }
    body
}

/// The answer to [`Request::Limits`] in `body`: the limits, or the status when it is a refusal.
/// `None` for anything that is not exactly one such answer.
pub fn decode_limits(body: &[u8]) -> Option<Result<TpmLimits, u8>> {
    match body {
        [STATUS_OK, rest @ ..] if rest.len() == 12 => {
            let number = |at: usize| {
                u32::from_be_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]])
            };
            Some(Ok(TpmLimits {
                max_tries: number(0),
                interval_secs: number(4),
                recovery_secs: number(8),
            }))
        }
        [status @ (STATUS_WRONG | STATUS_LOCKED | STATUS_FAILED)] => Some(Err(*status)),
        _ => None,
    }
}

/// Reads one frame. `None` for a length of zero or over [`MAX_FRAME`], and an error for a stream that
/// ends or fails first. The body is in a buffer that is wiped when dropped.
///
/// # Errors
///
/// The I/O error of the stream, including a frame cut short.
pub fn read_frame(stream: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut length = [0_u8; 4];
    stream.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length == 0 || length > MAX_FRAME {
        return Ok(None);
    }
    let mut body = Zeroizing::new(vec![0_u8; length]);
    stream.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Writes one frame.
///
/// # Errors
///
/// The I/O error of the stream, or `InvalidInput` for a body that is empty or over [`MAX_FRAME`].
pub fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a frame of this size",
        ));
    }
    let length = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(body)
}

#[cfg(test)]
mod tests;
