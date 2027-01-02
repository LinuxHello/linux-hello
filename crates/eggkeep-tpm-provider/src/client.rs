//! The Agent's side of the conversation with the TPM provider: one request on a fresh connection to
//! its socket, and the answer.
//!
//! The client has no TPM code. It sends stretched authorisation values, never a PIN, and wipes them
//! when it is done. Every wait has a limit, so a provider that hangs makes the call fail and does
//! not hold a login.
//!
//! C4 component: `tpmProviderApi` ([workspace.dsl](https://github.com/Eggkeep/eggkeep-architecture/blob/main/workspace.dsl))

use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::wire::{
    decode_credential, decode_enrolled, decode_limits, decode_password, decode_response,
    decode_signature, encode_request, read_frame, write_frame, Auth, Blobs, MadeCredential,
    Password, Request, TpmLimits, Unlock, AUTH_BYTES, STATUS_LOCKED, STATUS_OK, STATUS_WRONG,
};

/// How long a call to the provider may take: a TPM command takes a fraction of a second, and a
/// busy chip a few.
const CALL_LIMIT: Duration = Duration::from_secs(15);

/// How long a call that sets a PIN may take. The TPM makes an RSA key for it, which took 5 seconds on
/// one hardware TPM and takes longer when the TPM is unlucky with its prime numbers. Giving up while
/// the provider still works would leave an unlock index in the TPM that no record names (#753). It
/// stays below the 45 seconds after which the provider counts as stuck.
const MAKE_LIMIT: Duration = Duration::from_secs(40);

/// How long the call `request` may take.
fn limit_of(request: &Request) -> Duration {
    match request {
        Request::Enrol { .. } | Request::EnrolWithUnlock { .. } => MAKE_LIMIT,
        _ => CALL_LIMIT,
    }
}

/// Why a call did not give an answer about the PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// The TPM is in dictionary-attack lockout.
    Locked,
    /// The provider is not there, did not answer in time, answered nonsense, or the TPM refused for
    /// a reason other than a wrong PIN.
    Failed,
}

/// The answer to [`TpmClient::history_macs`].
#[derive(Debug, PartialEq, Eq)]
pub struct HistoryAnswer {
    /// The history key: the one sent, or the one made for this request.
    pub key: Blobs,
    /// The keyed hashes, in the order of the inputs.
    pub macs: Vec<[u8; AUTH_BYTES]>,
}

/// A client of the provider at a socket path.
pub struct TpmClient {
    /// The provider's socket.
    path: PathBuf,
}

impl TpmClient {
    /// A client of the provider listening at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Makes a root key whose authorisation is `auth`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the provider or the TPM does not give a key.
    pub fn enrol(&self, auth: Auth) -> Result<Blobs, ClientError> {
        let answer = self.call(&Request::Enrol { auth })?;
        match (answer.status, answer.blobs) {
            (STATUS_OK, Some(blobs)) => Ok(blobs),
            (STATUS_LOCKED, _) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Makes the Agent's own key, A, whose password is `auth` (ADR-0029, decision 4). Needs no PIN
    /// and counts nothing in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the provider or the TPM does not give a key.
    pub fn make_agent_key(&self, auth: Auth) -> Result<Blobs, ClientError> {
        let answer = self.call(&Request::MakeAgentKey { auth })?;
        match (answer.status, answer.blobs) {
            (STATUS_OK, Some(blobs)) => Ok(blobs),
            (STATUS_LOCKED, _) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Whether `auth` is the authorisation of the root key in `blobs`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout, [`ClientError::Failed`] for anything that is not an
    /// answer about the PIN.
    pub fn verify(&self, blobs: Blobs, auth: Auth) -> Result<bool, ClientError> {
        match self.call(&Request::Verify { blobs, auth })?.status {
            STATUS_OK => Ok(true),
            STATUS_WRONG => Ok(false),
            STATUS_LOCKED => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Changes the authorisation of the root key in `blobs` from `old` to `new`; returns the new
    /// blobs.
    ///
    /// # Errors
    ///
    /// [`ClientError`]; a wrong `old` is [`ClientError::Failed`].
    pub fn change_auth(&self, blobs: Blobs, old: Auth, new: Auth) -> Result<Blobs, ClientError> {
        let answer = self.call(&Request::ChangeAuth { blobs, old, new })?;
        match (answer.status, answer.blobs) {
            (STATUS_OK, Some(blobs)) => Ok(blobs),
            (STATUS_LOCKED, _) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Whether the root key in `blobs` loads in this TPM. `false` when the TPM was cleared or
    /// replaced since the key was made, or the blob is damaged; no PIN is needed and nothing is
    /// counted.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout, [`ClientError::Failed`] for anything that is not an
    /// answer about the key.
    pub fn key_loads(&self, blobs: Blobs) -> Result<bool, ClientError> {
        self.key_loads_bound(blobs, None)
    }

    /// [`TpmClient::key_loads`] for a root key that may have the match branch of `unlock` as its
    /// policy (ADR-0029).
    ///
    /// # Errors
    ///
    /// As [`TpmClient::key_loads`].
    pub fn key_loads_bound(
        &self,
        blobs: Blobs,
        unlock: Option<Unlock>,
    ) -> Result<bool, ClientError> {
        match self.call(&Request::Loads { blobs, unlock })?.status {
            STATUS_OK => Ok(true),
            STATUS_WRONG => Ok(false),
            STATUS_LOCKED => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// The keyed hashes of `inputs` (one or two stretched values) made in the TPM with the history
    /// key under the root key in `blobs`, and that key, made now when `key` is `None` (ADR-0021,
    /// amendment of 2026-12-04). `Ok(None)` when `auth` is not the root key's authorisation.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout, [`ClientError::Failed`] for anything that is not an
    /// answer, among them a refusal to ask the TPM near its limit of wrong tries.
    pub fn history_macs(
        &self,
        blobs: Blobs,
        auth: Auth,
        key: Option<Blobs>,
        inputs: Vec<Auth>,
    ) -> Result<Option<HistoryAnswer>, ClientError> {
        self.history_macs_bound(blobs, None, auth, key, inputs)
    }

    /// [`TpmClient::history_macs`] for a root key that may have the match branch of `unlock` as its
    /// policy (ADR-0029).
    ///
    /// # Errors
    ///
    /// As [`TpmClient::history_macs`].
    pub fn history_macs_bound(
        &self,
        blobs: Blobs,
        unlock: Option<Unlock>,
        auth: Auth,
        key: Option<Blobs>,
        inputs: Vec<Auth>,
    ) -> Result<Option<HistoryAnswer>, ClientError> {
        let wanted = inputs.len();
        let answer = self.call(&Request::HistoryMacs {
            blobs,
            auth,
            key,
            inputs,
            unlock,
        })?;
        match (answer.status, answer.blobs) {
            (STATUS_OK, Some(key)) if answer.macs.len() == wanted => Ok(Some(HistoryAnswer {
                key,
                macs: answer.macs,
            })),
            (STATUS_WRONG, None) => Ok(None),
            (STATUS_LOCKED, _) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Enrols with the match branch (ADR-0029, decision 1): the provider makes the PIN-proof key
    /// and the unlock index, writes 1 to it with `pin`, then the root key whose password is `pin`
    /// and whose policy lets the Agent's key `agent` open it while the index holds 1. Returns the
    /// root key and its [`Unlock`], both for the Agent to keep.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout, [`ClientError::Failed`] otherwise.
    pub fn enrol_with_unlock(
        &self,
        pin: Auth,
        agent: Blobs,
        agent_auth: Auth,
    ) -> Result<(Blobs, Unlock), ClientError> {
        let answer = self.exchange(&Request::EnrolWithUnlock {
            pin,
            agent,
            agent_auth,
        })?;
        match decode_enrolled(&answer) {
            Some(Ok(enrolled)) => Ok(enrolled),
            Some(Err(STATUS_LOCKED)) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Changes the PIN of a user enrolled with an unlock index, from `old` to `new`: the root
    /// key's password and the PIN-proof key's, so the window opens with the new PIN only. Returns
    /// the new root key and `Unlock`, which replace the old ones in the Agent's record.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout; [`ClientError::Failed`] otherwise, a wrong `old`
    /// included. The old record then still opens with the old PIN.
    pub fn change_pin(
        &self,
        root: Blobs,
        unlock: Unlock,
        old: Auth,
        new: Auth,
    ) -> Result<(Blobs, Unlock), ClientError> {
        let answer = self.exchange(&Request::ChangePin {
            root,
            unlock,
            old,
            new,
        })?;
        match decode_enrolled(&answer) {
            Some(Ok(changed)) => Ok(changed),
            Some(Err(STATUS_LOCKED)) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// [`TpmClient::verify`] for a root key enrolled with the match branch of `unlock`.
    ///
    /// # Errors
    ///
    /// As [`TpmClient::verify`].
    pub fn verify_bound(
        &self,
        root: Blobs,
        unlock: Unlock,
        auth: Auth,
    ) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::VerifyBound { root, unlock, auth })
    }

    /// Opens the unlock window with the PIN: `Ok(true)` once the index holds 1, `Ok(false)` for a
    /// wrong PIN, which counts in the TPM's lockout. The PIN is needed after every reboot
    /// (invariant 1).
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout, [`ClientError::Failed`] otherwise.
    pub fn open_window(&self, root: Blobs, unlock: Unlock, pin: Auth) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::OpenWindow { root, unlock, pin })
    }

    /// Closes the unlock window with the Agent's key: on lock, logout and before suspend (P-15).
    /// `Ok(())` also when the window was closed already.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the window could not be closed. The caller must then treat it as
    /// open.
    pub fn close_window(
        &self,
        root: Blobs,
        unlock: Unlock,
        agent: Blobs,
        agent_auth: Auth,
    ) -> Result<(), ClientError> {
        let answer = self.call(&Request::CloseWindow {
            root,
            unlock,
            agent,
            agent_auth,
        })?;
        match answer.status {
            STATUS_OK => Ok(()),
            STATUS_LOCKED => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Opens the unlock window with the Agent's key, after a fingerprint or face match at the login or
    /// lock screen (ADR-0029, amendment of 2026-12-28). `Ok(false)` when the PIN was not typed since the
    /// last start: the TPM then lets nothing but the PIN open it.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the window could not be opened; it is then as it was.
    pub fn open_window_by_match(
        &self,
        root: Blobs,
        unlock: Unlock,
        agent: Blobs,
        agent_auth: Auth,
    ) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::OpenWindowByMatch {
            root,
            unlock,
            agent,
            agent_auth,
        })
    }

    /// Whether the PIN of the user of `unlock` was typed since the last start of the machine. Only the
    /// TPM knows it: it marks the index as unwritten at every start.
    ///
    /// # Errors
    ///
    /// As [`TpmClient::window_is_open`]. The caller must then take it as not typed.
    pub fn pin_typed_since_start(&self, unlock: Unlock) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::PinTypedSinceStart { unlock })
    }

    /// Removes the unlock index of `unlock` from the TPM. `Ok(())` also when it is not there.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when it may still be there: the provider cannot be reached, or the index at that
    /// place is not the one `unlock` describes.
    pub fn forget_unlock(&self, unlock: Unlock) -> Result<(), ClientError> {
        match self.call(&Request::ForgetUnlock { unlock })?.status {
            STATUS_OK => Ok(()),
            STATUS_LOCKED => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Whether the unlock window of `unlock` is open now, so that a fingerprint or face match would
    /// open the root key. It opens no key.
    ///
    /// # Errors
    ///
    /// [`ClientError::Failed`] when there is no such index, it is not one the provider made, or the
    /// provider cannot be reached.
    pub fn window_is_open(&self, unlock: Unlock) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::WindowIsOpen { unlock })
    }

    /// Opens the root key through the match branch, as a fingerprint or face match does:
    /// `Ok(true)` when the TPM let it open, `Ok(false)` when the window is not open (P-06).
    ///
    /// # Errors
    ///
    /// [`ClientError`] for a refusal, such as a signature by another key.
    pub fn open_by_match(
        &self,
        root: Blobs,
        unlock: Unlock,
        agent: Blobs,
        agent_auth: Auth,
    ) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::OpenByMatch {
            root,
            unlock,
            agent,
            agent_auth,
        })
    }

    /// Makes a passkey key for the relying party whose id hash is `rp_id_hash`, under the root key
    /// opened with `pin` (#581). `unlock` is the root key's unlock index when it has one. Without
    /// `site_key` the provider makes the user's site key and returns it with the passkey key.
    /// `Ok(None)` for a wrong PIN, which counts in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout; [`ClientError::Failed`] otherwise, among them a refusal
    /// to ask the TPM near its limit of wrong tries.
    pub fn make_credential(
        &self,
        root: Blobs,
        unlock: Option<Unlock>,
        pin: Auth,
        site_key: Option<Blobs>,
        rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError> {
        self.made(&Request::MakeCredential {
            root,
            unlock,
            pin,
            site_key,
            rp_id_hash,
        })
    }

    /// Signs `digest` with the passkey key `key` for the relying party whose id hash is
    /// `rp_id_hash`, under the root key opened with `pin` (#581): `r || s`. `Ok(None)` for a wrong
    /// PIN, which counts in the TPM's lockout. A key of another relying party is refused by the TPM.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout; [`ClientError::Failed`] otherwise, a key of another
    /// relying party and a refusal near the TPM's limit of wrong tries among them.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_credential(
        &self,
        root: Blobs,
        unlock: Option<Unlock>,
        pin: Auth,
        site_key: Blobs,
        key: Blobs,
        rp_id_hash: [u8; 32],
        digest: [u8; 32],
    ) -> Result<Option<[u8; 64]>, ClientError> {
        self.signed(&Request::SignWithCredential {
            root,
            unlock,
            pin,
            site_key,
            key,
            rp_id_hash,
            digest,
        })
    }

    /// [`TpmClient::make_credential`] with the root key opened through its match branch, as a
    /// fingerprint or face match does (#582). `Ok(None)` when the window is not open (P-06).
    ///
    /// # Errors
    ///
    /// [`ClientError`] for a refusal, such as a signature by another key.
    pub fn make_credential_by_match(
        &self,
        root: Blobs,
        unlock: Unlock,
        agent: Blobs,
        agent_auth: Auth,
        site_key: Option<Blobs>,
        rp_id_hash: [u8; 32],
    ) -> Result<Option<MadeCredential>, ClientError> {
        self.made(&Request::MakeCredentialByMatch {
            root,
            unlock,
            agent,
            agent_auth,
            site_key,
            rp_id_hash,
        })
    }

    /// [`TpmClient::sign_with_credential`] with the root key opened through its match branch
    /// (#582). `Ok(None)` when the window is not open (P-06).
    ///
    /// # Errors
    ///
    /// [`ClientError`] for a refusal, such as a key of another relying party.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_credential_by_match(
        &self,
        root: Blobs,
        unlock: Unlock,
        agent: Blobs,
        agent_auth: Auth,
        site_key: Blobs,
        key: Blobs,
        rp_id_hash: [u8; 32],
        digest: [u8; 32],
    ) -> Result<Option<[u8; 64]>, ClientError> {
        self.signed(&Request::SignWithCredentialByMatch {
            root,
            unlock,
            agent,
            agent_auth,
            site_key,
            key,
            rp_id_hash,
            digest,
        })
    }

    /// Has the TPM seal `password`, the one of the person's passkey file, under the root key opened
    /// with `pin` (#673), and returns the sealed copy. `Ok(None)` for a wrong PIN, which counts in the
    /// TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout; [`ClientError::Failed`] otherwise.
    pub fn seal_password(
        &self,
        root: Blobs,
        unlock: Option<Unlock>,
        pin: Auth,
        password: Password,
    ) -> Result<Option<Blobs>, ClientError> {
        let answer = self.call(&Request::SealPassword {
            root,
            unlock,
            pin,
            password,
        })?;
        match (answer.status, answer.blobs) {
            (STATUS_OK, Some(sealed)) => Ok(Some(sealed)),
            (STATUS_WRONG, _) => Ok(None),
            (STATUS_LOCKED, _) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// The password sealed in `sealed`, with the root key opened with `pin` (#673). `Ok(None)` for a
    /// wrong PIN, which counts in the TPM's lockout.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout; [`ClientError::Failed`] otherwise, a copy sealed under
    /// another root key among them.
    pub fn unseal_password(
        &self,
        root: Blobs,
        unlock: Option<Unlock>,
        pin: Auth,
        sealed: Blobs,
    ) -> Result<Option<Password>, ClientError> {
        self.unsealed(&Request::UnsealPassword {
            root,
            unlock,
            pin,
            sealed,
        })
    }

    /// [`TpmClient::unseal_password`] with the root key opened through its match branch, as a
    /// fingerprint or face match does (#673). `Ok(None)` when the window is not open (P-06).
    ///
    /// # Errors
    ///
    /// [`ClientError`] for a refusal, such as a copy sealed under another root key.
    pub fn unseal_password_by_match(
        &self,
        root: Blobs,
        unlock: Unlock,
        agent: Blobs,
        agent_auth: Auth,
        sealed: Blobs,
    ) -> Result<Option<Password>, ClientError> {
        self.unsealed(&Request::UnsealPasswordByMatch {
            root,
            unlock,
            agent,
            agent_auth,
            sealed,
        })
    }

    /// The answer to a request that gives the password back.
    fn unsealed(&self, request: &Request) -> Result<Option<Password>, ClientError> {
        match decode_password(&self.exchange(request)?) {
            Some(Ok(password)) => Ok(Some(password)),
            Some(Err(STATUS_WRONG)) => Ok(None),
            Some(Err(STATUS_LOCKED)) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// The answer to a request that makes a passkey key.
    fn made(&self, request: &Request) -> Result<Option<MadeCredential>, ClientError> {
        match decode_credential(&self.exchange(request)?) {
            Some(Ok(made)) => Ok(Some(made)),
            Some(Err(STATUS_WRONG)) => Ok(None),
            Some(Err(STATUS_LOCKED)) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// The answer to a request that signs with a passkey key.
    fn signed(&self, request: &Request) -> Result<Option<[u8; 64]>, ClientError> {
        match decode_signature(&self.exchange(request)?) {
            Some(Ok(signature)) => Ok(Some(signature)),
            Some(Err(STATUS_WRONG)) => Ok(None),
            Some(Err(STATUS_LOCKED)) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// The answer to a request whose status says yes ([`STATUS_OK`]) or no ([`STATUS_WRONG`]).
    fn yes_or_no(&self, request: &Request) -> Result<bool, ClientError> {
        match self.call(request)?.status {
            STATUS_OK => Ok(true),
            STATUS_WRONG => Ok(false),
            STATUS_LOCKED => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// Whether the TPM says that it is emulated in software (#898).
    ///
    /// # Errors
    ///
    /// [`ClientError::Failed`] when the TPM does not name its maker or the provider cannot be reached. The
    /// caller must then not take it for a hardware TPM.
    pub fn is_software(&self) -> Result<bool, ClientError> {
        self.yes_or_no(&Request::IsSoftware)
    }

    /// The limits the TPM reports for wrong authorisations.
    ///
    /// # Errors
    ///
    /// [`ClientError::Locked`] in lockout, [`ClientError::Failed`] otherwise.
    pub fn limits(&self) -> Result<TpmLimits, ClientError> {
        let answer = self.exchange(&Request::Limits)?;
        match decode_limits(&answer) {
            Some(Ok(limits)) => Ok(limits),
            Some(Err(STATUS_LOCKED)) => Err(ClientError::Locked),
            _ => Err(ClientError::Failed),
        }
    }

    /// One request, one answer, on a fresh connection.
    fn call(&self, request: &Request) -> Result<crate::wire::Response, ClientError> {
        let answer = self.exchange(request)?;
        decode_response(&answer).ok_or(ClientError::Failed)
    }

    /// The body the provider answers to `request`, on a fresh connection.
    fn exchange(&self, request: &Request) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        let body = encode_request(request).ok_or(ClientError::Failed)?;
        let mut stream = UnixStream::connect(&self.path).map_err(|_| ClientError::Failed)?;
        stream
            .set_read_timeout(Some(limit_of(request)))
            .and_then(|()| stream.set_write_timeout(Some(CALL_LIMIT)))
            .map_err(|_| ClientError::Failed)?;
        write_frame(&mut stream, &body).map_err(|_| ClientError::Failed)?;
        let answer = read_frame(&mut stream)
            .map_err(|_| ClientError::Failed)?
            .ok_or(ClientError::Failed)?;
        Ok(answer)
    }
}
