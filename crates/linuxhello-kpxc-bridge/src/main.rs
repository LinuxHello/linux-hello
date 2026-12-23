//! linuxhello-kpxc-bridge: answers one request of the Agent from the person's passkey file.
//!
//! systemd owns the socket and starts this program for each connection, as the person, with the
//! connection as its standard input and output (ADR-0035). It keeps nothing between requests; the
//! library says what it does and refuses. Before it reads anything it marks itself not dumpable, so
//! that no other program of the person can read its memory, and it refuses to run unless its AppArmor
//! profile enforces it (P-24). The units and that profile are not written yet (#674).
//!
//! C4 container: `kpxcBridge` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

use linuxhello_dbus::confinement::{enforced, own_label};
use linuxhello_kpxc_bridge::server::{file_of, serve, Outcome, LIMIT};

/// The AppArmor profile the bridge must run under.
const PROFILE: &str = "linuxhello-kpxc-bridge";

/// Makes the process not dumpable and refuses to run unless [`PROFILE`] enforces it.
///
/// # Errors
/// The reason the bridge must not run, for the journal.
fn guard() -> Result<(), String> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("cannot mark the process not dumpable: {e}"))?;
    match own_label() {
        Some(label) if enforced(&label, PROFILE) => Ok(()),
        label => Err(format!(
            "refusing to start: the AppArmor profile {PROFILE} does not enforce this process (its label is {:?})",
            label.as_deref().map_or("unknown", |l| l.trim_end_matches(['\n', '\0']))
        )),
    }
}

/// Serves the connection systemd passed as standard input.
///
/// # Errors
/// The reason there was nothing to serve, for the journal.
fn run() -> Result<Outcome, String> {
    guard()?;
    let path = file_of(std::env::var_os("HOME")).ok_or("no home directory was given")?;
    let connection = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("standard input: {e}"))?;
    Ok(serve(&mut UnixStream::from(connection), &path, LIMIT))
}

fn main() -> ExitCode {
    match run() {
        Ok(outcome) => {
            eprintln!("linuxhello-kpxc-bridge: {outcome}");
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("linuxhello-kpxc-bridge: {reason}");
            ExitCode::FAILURE
        }
    }
}
