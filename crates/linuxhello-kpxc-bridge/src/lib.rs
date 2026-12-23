//! linuxhello-kpxc-bridge: signs with the portable passkeys that a person keeps in KeePassXC.
//!
//! C4 container: `kpxcBridge`
//!
//! In plain words: a *portable* passkey is one the person can copy to another computer. Linux Hello
//! keeps these in a database file of the password manager KeePassXC that holds nothing but passkeys
//! (ADR-0035). KeePassXC cannot sign for a security key, so this container opens the file and signs
//! itself. Nothing outside it ever receives a private key (P-10).
//!
//! [`database`] reads and writes the file and signs. [`wire`] is what the Agent and the program say to
//! each other, and [`server`] answers one request on a connection. The program `linuxhello-kpxc-bridge`
//! puts them together; systemd starts it, confined by its AppArmor profile. [`client`] is the Agent's side.
//! The Agent asks it to set up the file (#675), for its list (#709) and to sign in (#580), and not yet
//! to make a passkey (#711).
//!
//! Everything that opens the file is behind the feature `database`, which the Agent leaves out.

#![forbid(unsafe_code)]

pub mod client;
#[cfg(feature = "database")]
pub mod database;
#[cfg(feature = "database")]
pub mod server;
pub mod wire;
