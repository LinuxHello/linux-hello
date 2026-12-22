//! linuxhello-kpxc-bridge: signs with the portable passkeys that a person keeps in KeePassXC.
//!
//! C4 container: `kpxcBridge`
//!
//! In plain words: a *portable* passkey is one the person can copy to another computer. Linux Hello
//! keeps these in a database file of the password manager KeePassXC that holds nothing but passkeys
//! (ADR-0035). KeePassXC cannot sign for a security key, so this container opens the file and signs
//! itself. Nothing outside it ever receives a private key (P-10).
//!
//! What exists today is [`database`], the part that reads and writes the file and signs. The program
//! that serves it to the Agent is not built yet (#659), so no website is answered with it.

#![forbid(unsafe_code)]

pub mod database;
