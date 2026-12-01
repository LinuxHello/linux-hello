//! Stretching a PIN before it reaches the TPM (ADR-0021, decision 2, and its amendment of
//! 2026-11-19 for the parameters).
//!
//! In plain words: a PIN is short, and whatever sits between the Agent and the TPM (a bus trace of
//! TPM commands, a captured command) should not see it, or be able to guess it quickly. So the PIN
//! is never given to the TPM as it is typed. It is first normalised, so that the same PIN typed on
//! two keyboards is the same bytes, and then run through a deliberately slow function, Argon2id,
//! together with a random salt that belongs to the user. What comes out is 32 bytes, and that value
//! is what the TPM is given as the authorisation of the user's root key.
//!
//! Normalisation is Unicode NFKC: a PIN typed with full-width digits is the same as one typed with
//! ordinary digits. The normalised text is kept in a fixed buffer that is wiped on drop and never
//! grows (growing would leave a copy of the PIN behind in freed memory); a PIN whose normal form
//! does not fit is refused. [`Stretched`] has no `Debug`, so it cannot be printed by accident.
//!
//! The user's uid goes in too, as Argon2's associated data (four bytes, big-endian), so that the
//! same PIN and salt give another value for another user. A record copied over another user's then
//! does not open with the copier's PIN: it is checked for the other uid, and that value is not the
//! key's authorisation (`a_pin_record_copied_over_another_users_does_not_open_with_the_copiers_pin`,
//! review finding R-19, #449).
//!
//! The parameters travel with the record they were used for ([`Params`]), so they can be raised
//! later without breaking an existing key: a user's root key is created with the parameters in the
//! record, and the next PIN change may write stronger ones.
//!
//! Security property: `pin_buffers_are_cleared_after_use` (the buffers) and the tests of this module.
//!
//! C4 component: `pinManager` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::sync::{Condvar, Mutex, PoisonError};

use argon2::{
    Algorithm, Argon2, AssociatedData, Block, Params as Argon2Params, ParamsBuilder, Version,
};
use unicode_normalization::{is_nfkc_quick, IsNormalized};
use zeroize::{Zeroize, Zeroizing};

/// The bytes of the salt: random, one per user, kept with the user's root-key record.
pub const SALT_BYTES: usize = 16;

/// The bytes of the result: the length of a SHA-256 digest, the largest authorisation value a TPM
/// accepts for a key whose name algorithm is SHA-256.
pub const OUTPUT_BYTES: usize = 32;

/// The most bytes a normalised PIN may take. A PIN is at most 256 bytes
/// ([`crate::pinsocket::MAX_PIN_BYTES`]); NFKC can lengthen it, and one character can become many.
const NORMALISED_BYTES: usize = 4096;

/// The cost of stretching: Argon2id's memory in kibibytes, passes and lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over the memory.
    pub passes: u32,
    /// Lanes (parallelism).
    pub lanes: u32,
}

impl Params {
    /// The parameters of ADR-0021's amendment: 64 MiB, 3 passes, 1 lane. The cost on a laptop
    /// is about a tenth of a second (measured in the pull request that added this module).
    pub const DEFAULT: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };

    /// The weakest parameters that are accepted at all: below these a record is refused rather
    /// than trusted, so that a damaged or forged record cannot make the stretching trivial.
    pub const MINIMUM: Self = Self {
        memory_kib: 16 * 1024,
        passes: 2,
        lanes: 1,
    };

    /// The most that is accepted: above these a record is refused too, so that a forged record
    /// cannot make the Agent allocate gigabytes or compute for minutes.
    pub const MAXIMUM: Self = Self {
        memory_kib: 1024 * 1024,
        passes: 16,
        lanes: 8,
    };

    /// Whether the parameters are between [`Params::MINIMUM`] and [`Params::MAXIMUM`].
    pub fn acceptable(&self) -> bool {
        let (min, max) = (Self::MINIMUM, Self::MAXIMUM);
        (min.memory_kib..=max.memory_kib).contains(&self.memory_kib)
            && (min.passes..=max.passes).contains(&self.passes)
            && (min.lanes..=max.lanes).contains(&self.lanes)
    }
}

/// Why a PIN could not be stretched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfError {
    /// The PIN is empty or not text (UTF-8).
    NotText,
    /// The normal form of the PIN does not fit the buffer.
    TooLong,
    /// The parameters are outside [`Params::MINIMUM`] and [`Params::MAXIMUM`].
    BadParams,
    /// Argon2 refused the input or could not allocate its memory.
    Failed,
}

/// The stretched PIN: what the TPM is given as an authorisation value. It is wiped on drop and
/// has no `Debug`.
pub struct Stretched(Zeroizing<[u8; OUTPUT_BYTES]>);

impl Stretched {
    /// The 32 bytes.
    pub fn as_bytes(&self) -> &[u8; OUTPUT_BYTES] {
        &self.0
    }
}

/// The NFKC normal form of `pin`, in a buffer that is wiped on drop and never grows; the number of
/// bytes in use. A PIN that is already in normal form, which every PIN of digits and ASCII letters
/// is, is copied as it is. Any other PIN is normalised here, in buffers of the Agent's own that are
/// wiped too, never by the normalising iterator of `unicode-normalization`, whose buffer of pending
/// characters is not wiped (`a_pin_in_normal_form_skips_the_normaliser`,
/// `the_normal_form_is_the_one_unicode_defines`, review finding R-28, #370).
fn normalise(pin: &[u8]) -> Result<(Zeroizing<[u8; NORMALISED_BYTES]>, usize), KdfError> {
    let text = std::str::from_utf8(pin).map_err(|_| KdfError::NotText)?;
    if text.is_empty() {
        return Err(KdfError::NotText);
    }
    let mut buffer = Zeroizing::new([0_u8; NORMALISED_BYTES]);
    if already_normal(text) {
        let used = text.len();
        buffer
            .get_mut(..used)
            .ok_or(KdfError::TooLong)?
            .copy_from_slice(text.as_bytes());
        return Ok((buffer, used));
    }
    let mut chars = Zeroizing::new([0_u32; MAX_DECOMPOSED]);
    let count = nfkc_into(text, &mut chars)?;
    let mut used = 0;
    for &code in &chars[..count] {
        let c = char::from_u32(code).ok_or(KdfError::NotText)?;
        let width = c.len_utf8();
        let place = buffer
            .get_mut(used..used + width)
            .ok_or(KdfError::TooLong)?;
        c.encode_utf8(place);
        used += width;
    }
    Ok((buffer, used))
}

/// Whether `text` is certainly in NFKC already, by Unicode's quick check, which looks at one
/// character at a time and keeps none. "Maybe" counts as no, and [`nfkc_into`] decides.
fn already_normal(text: &str) -> bool {
    is_nfkc_quick(text.chars()) == IsNormalized::Yes
}

/// The most characters a PIN may have once fully decomposed. The Agent takes PINs of at most 256
/// bytes, and the longest compatibility decomposition is 18 characters, so 4096 leaves room.
const MAX_DECOMPOSED: usize = 4096;

/// Writes the NFKC form of `text` into `chars`, as Unicode Standard Annex 15 defines it: the
/// compatibility decomposition of every character, the combining marks of each run put in their
/// canonical order, then canonical composition. It works only in `chars`, which the caller wipes,
/// and uses the crate's tables one character at a time; it returns the number of characters.
///
/// # Errors
///
/// [`KdfError::TooLong`] when the decomposition does not fit in `chars`.
fn nfkc_into(text: &str, chars: &mut [u32; MAX_DECOMPOSED]) -> Result<usize, KdfError> {
    use unicode_normalization::char::{canonical_combining_class, compose, decompose_compatible};
    let class = |code: u32| char::from_u32(code).map_or(0, canonical_combining_class);

    // Decompose.
    let mut count = 0;
    let mut full = false;
    for c in text.chars() {
        decompose_compatible(c, |d| match chars.get_mut(count) {
            Some(place) => {
                *place = u32::from(d);
                count += 1;
            }
            None => full = true,
        });
        if full {
            return Err(KdfError::TooLong);
        }
    }

    // Put each run of combining marks in canonical order: a stable insertion sort by class, which
    // never moves a mark past a starter (class 0).
    for i in 1..count {
        let mut j = i;
        let moving = class(chars[j]);
        while j > 0 && moving != 0 && class(chars[j - 1]) > moving {
            chars.swap(j - 1, j);
            j -= 1;
        }
    }

    // Compose, in place: a mark joins the last starter when nothing between them blocks it, that
    // is when nothing is between them, or the last mark left between has a lower class.
    let mut out = 0;
    let mut starter: Option<usize> = None;
    let mut last_class: Option<u8> = None;
    for i in 0..count {
        let code = chars[i];
        let ch_class = class(code);
        if let Some(s) = starter {
            let unblocked = last_class.is_none_or(|last| last < ch_class);
            let joined = match (char::from_u32(chars[s]), char::from_u32(code)) {
                (Some(a), Some(b)) if unblocked => compose(a, b),
                _ => None,
            };
            if let Some(joined) = joined {
                chars[s] = u32::from(joined);
                continue;
            }
        }
        if ch_class == 0 {
            starter = Some(out);
            last_class = None;
        } else {
            last_class = Some(ch_class);
        }
        chars[out] = code;
        out += 1;
    }
    // What lies past the result is wiped with the rest when the caller drops `chars`.
    Ok(out)
}

/// How many stretchings may run at once, in the whole Agent. Each one allocates up to
/// [`Params::DEFAULT`]'s 64 MiB, and the unit's `MemoryMax` is 1 GiB, so a user who started many PIN
/// checks at once could use the memory of everybody else's; the rest wait for a place
/// (`at_most_four_stretchings_run_at_once`, review finding R-05, #348).
const MAX_AT_ONCE: usize = 4;

/// The places for stretchings: how many are taken, and who waits.
static PLACES: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

/// A place for one stretching, given back when dropped.
struct Place;

impl Place {
    /// Waits for a place.
    fn take() -> Self {
        let (taken, freed) = &PLACES;
        let mut taken = taken.lock().unwrap_or_else(PoisonError::into_inner);
        while *taken >= MAX_AT_ONCE {
            taken = freed.wait(taken).unwrap_or_else(PoisonError::into_inner);
        }
        *taken += 1;
        Self
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let (taken, freed) = &PLACES;
        *taken.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
        freed.notify_one();
    }
}

/// The most stretchings that have run at once since the process started, for the test.
#[cfg(test)]
static MOST_AT_ONCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Stretches `pin` for the user `uid` with `salt` and `params`: NFKC, then Argon2id with the uid as
/// its associated data, 32 bytes out. At most four
/// (`MAX_AT_ONCE`) stretchings run at once; a call waits for its turn, before it takes its memory.
///
/// # Errors
///
/// [`KdfError`] for a PIN that is empty, not text or too long, parameters outside the accepted
/// range, or an Argon2 failure.
pub fn stretch(
    pin: &[u8],
    salt: &[u8; SALT_BYTES],
    params: &Params,
    uid: u32,
) -> Result<Stretched, KdfError> {
    if !params.acceptable() {
        return Err(KdfError::BadParams);
    }
    let _place = Place::take();
    #[cfg(test)]
    {
        let now = *PLACES.0.lock().unwrap_or_else(PoisonError::into_inner);
        MOST_AT_ONCE.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
    }
    let blocks = Argon2Params::new(
        params.memory_kib,
        params.passes,
        params.lanes,
        Some(OUTPUT_BYTES),
    )
    .map_err(|_| KdfError::BadParams)?
    .block_count();
    // The memory of the stretching is ours, not the library's: argon2 frees its own blocks without
    // wiping them, and they hold values derived from the PIN. These are wiped when `memory` is
    // dropped, on every path (`the_stretching_memory_holds_pin_derived_values_until_wiped`,
    // review finding R-28, #370).
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| KdfError::Failed)?;
    memory.resize(blocks, Block::default());
    stretch_in(pin, salt, params, uid, &mut memory)
}

/// [`stretch`] in the memory the caller gives, which must have the number of blocks Argon2 wants for `params` and
/// is left holding what the stretching computed: the caller wipes it.
fn stretch_in(
    pin: &[u8],
    salt: &[u8; SALT_BYTES],
    params: &Params,
    uid: u32,
    memory: &mut [Block],
) -> Result<Stretched, KdfError> {
    let (normalised, used) = normalise(pin)?;
    let argon_params = ParamsBuilder::new()
        .m_cost(params.memory_kib)
        .t_cost(params.passes)
        .p_cost(params.lanes)
        .output_len(OUTPUT_BYTES)
        .data(AssociatedData::new(&uid.to_be_bytes()).map_err(|_| KdfError::Failed)?)
        .build()
        .map_err(|_| KdfError::BadParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0_u8; OUTPUT_BYTES]);
    argon
        .hash_password_into_with_memory(&normalised[..used], salt, &mut *out, memory)
        .map_err(|_| KdfError::Failed)?;
    // `normalised` is wiped when it goes out of scope; say so for the part that was in use too.
    drop(normalised);
    Ok(Stretched(out))
}

/// Wipes a buffer; for callers that hold a PIN of their own.
pub fn wipe(buffer: &mut [u8]) {
    buffer.zeroize();
}

#[cfg(test)]
mod tests;
