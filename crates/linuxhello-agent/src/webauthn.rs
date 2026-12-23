//! The bytes of a TPM passkey as the browser sees them: the credential ID, the authenticator data,
//! the public key in COSE form, the digest the TPM signs and the signature in DER (#591, for the
//! back end of #587).
//!
//! In plain words: the TPM provider makes a passkey key and signs with it (#583), and answers with
//! raw parts: the blobs of the key, its public point, and a signature as two numbers `r` and `s`.
//! A browser expects them in the formats of WebAuthn. This module turns the one into the other. It
//! has no bus, no provider and no I/O, so every format is tested here.
//!
//! - The **credential ID** is the provider's self-contained blob (spike 0094, spike 0119): a
//!   version byte, a 16-byte tag, then the site key's and the passkey key's blobs, each part as a
//!   two-byte big-endian length and its bytes. The TPM wraps the blobs and binds the key to its
//!   relying party, so an ID shown to another site opens nothing. The **tag** is a hash over the
//!   public part of the user's root key, the relying party and the blobs. By it the Agent tells,
//!   without the key, an ID it made from one of another TPM or from before a reset (#631). It is a
//!   hint and not a proof: whether a key signs is for the TPM to decide. It differs for every
//!   credential, so two websites cannot link a user by it
//!   (`the_tag_differs_for_each_credential_and_relying_party`). There is one encoding of each ID
//!   (`a_credential_id_round_trips_and_has_one_encoding`), anything else is refused
//!   (`a_credential_id_that_is_not_exactly_one_is_refused`), and an ID stays within the
//!   1023 bytes browsers accept (`a_credential_id_over_the_limit_is_refused`).
//! - The **authenticator data** is the relying party's hash, the flags and a sign count of 0, which
//!   WebAuthn allows for an authenticator without a counter
//!   (`assertion_auth_data_is_hash_flags_and_a_zero_count`). A new credential adds the AAGUID
//!   (16 zero bytes, allowed with the attestation format "none"), the ID and the COSE key
//!   (`creation_auth_data_carries_the_credential`).
//! - The **COSE key** is the fixed layout of an ES256 key
//!   (`the_cose_key_is_es256_and_carries_the_point`).
//! - The TPM signs **SHA-256 of the authenticator data and the client data hash**
//!   (`the_signed_digest_is_sha256_of_auth_data_and_client_data_hash`), and the browser gets the
//!   signature as **DER** with minimal integers (`der_signature_is_minimal`).
//!
//! Nothing here is secret: the blobs are wrapped by the TPM, and points and signatures are public.
//!
//! C4 component: `dbusApi` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)): it builds the result fields of the `Ctap*` members.

use linuxhello_tpm_provider::wire::Blobs;
use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests;

/// The largest credential ID: what browsers accept.
pub const MAX_CREDENTIAL_ID: usize = 1023;

/// The version byte of a credential ID this Agent writes.
const CREDENTIAL_ID_VERSION: u8 = 1;

/// The length of the tag in a credential ID.
const TAG_BYTES: usize = 16;

/// What the hash of a tag starts with, so that it is never a hash made for another purpose.
const TAG_LABEL: &[u8] = b"linuxhello credential id tag v1\0";

/// Flag bit: the user was present.
pub const FLAG_UP: u8 = 0x01;
/// Flag bit: the user was verified.
pub const FLAG_UV: u8 = 0x04;
/// Flag bit: attested credential data follows.
pub const FLAG_AT: u8 = 0x40;
/// The authenticator data flag `BE`: the passkey may be copied to another computer.
pub const FLAG_BE: u8 = 0x08;
/// The authenticator data flag `BS`: the passkey is copied.
pub const FLAG_BS: u8 = 0x10;

/// The AAGUID: zero, which WebAuthn allows with the attestation format "none".
const AAGUID: [u8; 16] = [0; 16];

/// The length of the authenticator data without attested credential data.
const AUTH_DATA_BYTES: usize = 37;

/// The length of an ES256 COSE key.
const COSE_ES256_BYTES: usize = 77;

/// SHA-256 of the relying-party id, as WebAuthn and the TPM provider use it.
#[must_use]
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// The credential ID of a TPM passkey: version 1, the tag for `root_public` and `rp_id_hash`, then
/// `site_key.public`, `site_key.private`, `key.public` and `key.private`, each as a two-byte
/// big-endian length and the bytes. `root_public` is the public part of the user's root key.
/// `None` when it would be over [`MAX_CREDENTIAL_ID`].
#[must_use]
pub fn encode_credential_id(
    root_public: &[u8],
    rp_id_hash: &[u8; 32],
    site_key: &Blobs,
    key: &Blobs,
) -> Option<Vec<u8>> {
    let parts = [
        &site_key.public,
        &site_key.private,
        &key.public,
        &key.private,
    ];
    let length = 1 + TAG_BYTES + parts.iter().map(|part| 2 + part.len()).sum::<usize>();
    if length > MAX_CREDENTIAL_ID {
        return None;
    }
    let mut blobs = Vec::with_capacity(length - 1 - TAG_BYTES);
    for part in parts {
        // Within MAX_CREDENTIAL_ID, so the length fits two bytes.
        blobs.extend_from_slice(&u16::try_from(part.len()).ok()?.to_be_bytes());
        blobs.extend_from_slice(part);
    }
    let mut id = Vec::with_capacity(length);
    id.push(CREDENTIAL_ID_VERSION);
    id.extend_from_slice(&tag(root_public, rp_id_hash, &blobs));
    id.extend_from_slice(&blobs);
    Some(id)
}

/// The tag of a credential ID: the first [`TAG_BYTES`] bytes of SHA-256 over [`TAG_LABEL`],
/// `root_public` with its length before it, `rp_id_hash` and `blobs`, the four parts as they are
/// encoded. The length keeps two different inputs from being the same bytes in a row.
fn tag(root_public: &[u8], rp_id_hash: &[u8; 32], blobs: &[u8]) -> [u8; TAG_BYTES] {
    let mut hash = Sha256::new();
    hash.update(TAG_LABEL);
    hash.update((root_public.len() as u64).to_be_bytes());
    hash.update(root_public);
    hash.update(rp_id_hash);
    hash.update(blobs);
    let digest = hash.finalize();
    let mut tag = [0; TAG_BYTES];
    tag.copy_from_slice(&digest[..TAG_BYTES]);
    tag
}

/// The site key and the passkey key in `id`, if it carries the tag for `root_public` and
/// `rp_id_hash`: an ID [`encode_credential_id`] made with the same two. `None` for an ID of
/// another TPM, from before a reset or of another relying party, and for all that
/// [`decode_credential_id`] refuses.
#[must_use]
pub fn own_credential_id(
    root_public: &[u8],
    rp_id_hash: &[u8; 32],
    id: &[u8],
) -> Option<(Blobs, Blobs)> {
    let keys = decode_credential_id(id)?;
    let (found, blobs) = id.get(1..)?.split_first_chunk::<TAG_BYTES>()?;
    (*found == tag(root_public, rp_id_hash, blobs)).then_some(keys)
}

/// The site key and the passkey key in `id`, whatever its tag says; [`own_credential_id`] checks
/// the tag. `None` for anything that has not the shape of an ID [`encode_credential_id`] writes:
/// another version, a short or cut part, bytes left over, or over [`MAX_CREDENTIAL_ID`].
#[must_use]
pub fn decode_credential_id(id: &[u8]) -> Option<(Blobs, Blobs)> {
    if id.len() > MAX_CREDENTIAL_ID {
        return None;
    }
    let (&version, rest) = id.split_first()?;
    if version != CREDENTIAL_ID_VERSION {
        return None;
    }
    let (_tag, mut rest) = rest.split_first_chunk::<TAG_BYTES>()?;
    let mut part = || -> Option<Vec<u8>> {
        let (length, after) = rest.split_first_chunk::<2>()?;
        let length = usize::from(u16::from_be_bytes(*length));
        if after.len() < length {
            return None;
        }
        let (bytes, after) = after.split_at(length);
        rest = after;
        Some(bytes.to_vec())
    };
    let site_key = Blobs {
        public: part()?,
        private: part()?,
    };
    let key = Blobs {
        public: part()?,
        private: part()?,
    };
    rest.is_empty().then_some((site_key, key))
}

/// The COSE_Key of an ES256 public key (kty 2, alg -7, crv 1, x, y) from an uncompressed point.
/// `None` unless the point starts with `0x04`.
#[must_use]
pub fn cose_es256(point: &[u8; 65]) -> Option<[u8; COSE_ES256_BYTES]> {
    if point[0] != 0x04 {
        return None;
    }
    let mut cose = [0; COSE_ES256_BYTES];
    // A map of five: 1 (kty): 2 (EC2), 3 (alg): -7 (ES256), -1 (crv): 1 (P-256), -2 (x): 32 bytes,
    // -3 (y): 32 bytes.
    cose[..10].copy_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    cose[10..42].copy_from_slice(&point[1..33]);
    cose[42..45].copy_from_slice(&[0x22, 0x58, 0x20]);
    cose[45..].copy_from_slice(&point[33..]);
    Some(cose)
}

/// The authenticator data of an assertion: the relying party's hash, `flags`, and a sign count of
/// 0.
#[must_use]
pub fn assertion_auth_data(rp_id_hash: &[u8; 32], flags: u8) -> [u8; AUTH_DATA_BYTES] {
    let mut data = [0; AUTH_DATA_BYTES];
    data[..32].copy_from_slice(rp_id_hash);
    data[32] = flags;
    data
}

/// The authenticator data of a new credential: as [`assertion_auth_data`] with [`FLAG_AT`] set,
/// then the AAGUID, the ID's length, the ID and the COSE key. `None` if the ID is over
/// [`MAX_CREDENTIAL_ID`] or the point is not uncompressed.
#[must_use]
pub fn creation_auth_data(
    rp_id_hash: &[u8; 32],
    flags: u8,
    credential_id: &[u8],
    point: &[u8; 65],
) -> Option<Vec<u8>> {
    if credential_id.len() > MAX_CREDENTIAL_ID {
        return None;
    }
    let cose = cose_es256(point)?;
    let mut data =
        Vec::with_capacity(AUTH_DATA_BYTES + AAGUID.len() + 2 + credential_id.len() + cose.len());
    data.extend_from_slice(&assertion_auth_data(rp_id_hash, flags | FLAG_AT));
    data.extend_from_slice(&AAGUID);
    data.extend_from_slice(&u16::try_from(credential_id.len()).ok()?.to_be_bytes());
    data.extend_from_slice(credential_id);
    data.extend_from_slice(&cose);
    Some(data)
}

/// What the TPM signs: SHA-256 of `auth_data` followed by `client_data_hash`.
#[must_use]
pub fn signed_digest(auth_data: &[u8], client_data_hash: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(auth_data);
    hash.update(client_data_hash);
    hash.finalize().into()
}

/// An ECDSA signature `r || s` as DER: a SEQUENCE of two INTEGERs, each in its fewest bytes, with
/// a leading zero when its first byte has the high bit set.
#[must_use]
pub fn der_signature(rs: &[u8; 64]) -> Vec<u8> {
    let (r, s) = rs.split_at(32);
    let r = der_integer(r);
    let s = der_integer(s);
    let mut der = Vec::with_capacity(2 + r.len() + s.len());
    der.push(0x30);
    // At most 2 * (2 + 33) = 70 bytes, so one length byte.
    der.push(u8::try_from(r.len() + s.len()).unwrap_or(u8::MAX));
    der.extend_from_slice(&r);
    der.extend_from_slice(&s);
    der
}

/// One unsigned big-endian number as a DER INTEGER.
fn der_integer(number: &[u8]) -> Vec<u8> {
    let first = number.iter().position(|&b| b != 0).unwrap_or(number.len());
    let digits = if first == number.len() {
        &[0][..]
    } else {
        &number[first..]
    };
    let pad = usize::from(digits[0] & 0x80 != 0);
    let mut integer = Vec::with_capacity(2 + pad + digits.len());
    integer.push(0x02);
    // At most 33 bytes.
    integer.push(u8::try_from(pad + digits.len()).unwrap_or(u8::MAX));
    if pad == 1 {
        integer.push(0);
    }
    integer.extend_from_slice(digits);
    integer
}
