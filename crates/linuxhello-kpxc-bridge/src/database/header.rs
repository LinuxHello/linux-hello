//! Checks the part of a KDBX 4 file that is read before the password can be checked.
//!
//! A KDBX file starts with a header in the clear. It says how much memory and time turning the
//! password into the key costs, and that work has to be done before anyone can tell whether the file
//! is genuine. So a file made by someone who does not know the password could ask for all the memory
//! of the machine. The `keepass` library obeys such a header, and it also panics on numbers that are
//! too short. This module therefore reads the header first and refuses both (P-23).

use super::Error;

/// Length of the signature and version in front of the first header field.
const PREFIX: usize = 12;
/// The first eight bytes of every KDBX file.
const SIGNATURE: [u8; 8] = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
/// Length of the checksums of the header and of each block.
const CHECKSUM: usize = 32;
/// The major version this bridge reads and writes.
const MAJOR_VERSION: u16 = 4;
/// Header field: the end of the header.
const FIELD_END: u8 = 0;
/// Header field: whether the content is compressed, a 32-bit number.
const FIELD_COMPRESSION: u8 = 3;
/// Header field: the settings of the key derivation.
const FIELD_KDF: u8 = 11;
/// Header field: data of other programs, in the same encoding as [`FIELD_KDF`].
const FIELD_PUBLIC_CUSTOM_DATA: u8 = 12;

/// The most work a file may ask for before its password is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Memory for Argon2, in bytes.
    pub memory: u64,
    /// Memory for Argon2 times its number of passes, in bytes: what decides how long it takes.
    pub memory_passes: u64,
    /// Threads for Argon2.
    pub lanes: u64,
    /// Rounds of the older AES key derivation.
    pub aes_rounds: u64,
}

impl Default for Limits {
    /// Far above what KeePassXC chooses by itself (64 MiB, about one second), and still bounded.
    fn default() -> Self {
        Self {
            memory: 1 << 30,
            memory_passes: 64 << 30,
            lanes: 64,
            aes_rounds: 1_000_000_000,
        }
    }
}

/// Takes `n` bytes from the front of `rest`.
///
/// # Errors
/// [`Error::Malformed`] when fewer are left.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    let (head, tail) = rest.split_at_checked(n).ok_or(Error::Malformed)?;
    *rest = tail;
    Ok(head)
}

/// Takes a 32-bit length and then that many bytes.
///
/// # Errors
/// [`Error::Malformed`] when fewer are left.
fn take_counted<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let length = number(take(rest, 4)?)?;
    take(rest, usize::try_from(length).map_err(|_| Error::Malformed)?)
}

/// Reads a little-endian number of 4 or 8 bytes. A negative one comes out as a very large one, which
/// every limit refuses.
///
/// # Errors
/// [`Error::Malformed`] for any other length.
fn number(bytes: &[u8]) -> Result<u64, Error> {
    if let Ok(four) = <[u8; 4]>::try_from(bytes) {
        return Ok(u64::from(u32::from_le_bytes(four)));
    }
    let eight = <[u8; 8]>::try_from(bytes).map_err(|_| Error::Malformed)?;
    Ok(u64::from_le_bytes(eight))
}

/// Walks through one dictionary of the header and calls `entry` with each key and number in it.
///
/// # Errors
/// [`Error::Malformed`] when a value has a length its type does not have, or the end is missing.
fn walk_dictionary(
    mut rest: &[u8],
    mut entry: impl FnMut(&[u8], u64) -> Result<(), Error>,
) -> Result<(), Error> {
    take(&mut rest, 2)?;
    loop {
        let kind = take(&mut rest, 1)?;
        if kind == [0] {
            return Ok(());
        }
        let key = take_counted(&mut rest)?;
        let value = take_counted(&mut rest)?;
        match (kind, value.len()) {
            ([0x04 | 0x0c], 4) | ([0x05 | 0x0d], 8) => entry(key, number(value)?)?,
            ([0x08 | 0x18 | 0x42], _) => {}
            _ => return Err(Error::Malformed),
        }
    }
}

/// Refuses a file that is not KDBX 4, whose header cannot be read safely, that asks for more work
/// than `limits` allows, or whose end is missing.
///
/// # Errors
/// [`Error::NotKdbx4`], [`Error::Malformed`] or [`Error::KeyDerivationTooExpensive`].
pub(super) fn check(file: &[u8], limits: &Limits) -> Result<(), Error> {
    let mut rest = file;
    let prefix = take(&mut rest, PREFIX)?;
    if prefix[..4] != SIGNATURE[..4] {
        return Err(Error::Malformed);
    }
    if prefix[..8] != SIGNATURE || prefix[10..12] != MAJOR_VERSION.to_le_bytes() {
        return Err(Error::NotKdbx4);
    }
    loop {
        let field = take(&mut rest, 1)?[0];
        let value = take_counted(&mut rest)?;
        match field {
            FIELD_END => return check_blocks(rest),
            FIELD_COMPRESSION if value.len() != 4 => return Err(Error::Malformed),
            FIELD_KDF => check_kdf(value, limits)?,
            FIELD_PUBLIC_CUSTOM_DATA => walk_dictionary(value, |_, _| Ok(()))?,
            _ => {}
        }
    }
}

/// Refuses content that does not end where it says it ends. Behind the header stand its two
/// checksums and then blocks of content, each with a checksum and its length; a block of length zero
/// is the last. The library also accepts a file from which that last block was cut off.
///
/// # Errors
/// [`Error::Malformed`].
fn check_blocks(mut rest: &[u8]) -> Result<(), Error> {
    take(&mut rest, 2 * CHECKSUM)?;
    loop {
        take(&mut rest, CHECKSUM)?;
        if take_counted(&mut rest)?.is_empty() {
            return if rest.is_empty() {
                Ok(())
            } else {
                Err(Error::Malformed)
            };
        }
    }
}

/// Refuses key derivation settings above `limits`.
///
/// # Errors
/// [`Error::Malformed`] or [`Error::KeyDerivationTooExpensive`].
fn check_kdf(settings: &[u8], limits: &Limits) -> Result<(), Error> {
    let (mut memory, mut passes) = (0, 0);
    walk_dictionary(settings, |key, value| {
        let limit = match key {
            b"M" => {
                memory = value.max(memory);
                limits.memory
            }
            b"I" => {
                passes = value.max(passes);
                limits.memory_passes
            }
            b"P" => limits.lanes,
            b"R" => limits.aes_rounds,
            _ => return Ok(()),
        };
        if value > limit {
            return Err(Error::KeyDerivationTooExpensive);
        }
        Ok(())
    })?;
    if memory.saturating_mul(passes) > limits.memory_passes {
        return Err(Error::KeyDerivationTooExpensive);
    }
    Ok(())
}
