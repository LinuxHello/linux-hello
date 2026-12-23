//! The TPM side of Linux Hello: the per-user root key and what is done with it.
//!
//! The key service (`keys`) creates a user's root key under a storage primary with the stretched
//! PIN as its authorisation, checks a PIN against it, changes the PIN in place, makes and uses
//! passkey keys, and seals the password of the passkey file, all in the sessions of ADR-0021,
//! decision 3. The server (`server`) takes one request at a time from the Agent on a Unix socket,
//! and [`client`] is the Agent's end of it, without TPM code. The two parts that need the TPM are
//! built with the feature `tpm` only, so that the Agent links no TPM library.
//!
//! The crate has no `unsafe` of its own: `tss-esapi` is the one dependency that talks to the
//! system's TSS2 libraries.
//!
//! C4 container: `tpmProvider` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

pub mod client;
pub mod wire;

#[cfg(feature = "tpm")]
pub mod keys;
#[cfg(feature = "tpm")]
pub mod server;
#[cfg(feature = "testing")]
pub mod testing;
