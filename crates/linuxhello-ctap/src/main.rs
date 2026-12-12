//! The uhid helper `linuxhello-ctap`: refuses to run unless its AppArmor profile enforces it, then
//! owns `io.github.LinuxHello.Ctap1` on the system bus and creates and removes each user's virtual
//! security key when the Agent asks (ADR-0030; #543). Each key's runner passes the browser's
//! requests to the Agent on the same connection (ADR-0033; #576). Every key goes when the process
//! ends.
//!
//! C4 container: `ctapHelper`

#![forbid(unsafe_code)]

use std::process::ExitCode;

use linuxhello_ctap::bus::serve_keys;
use linuxhello_ctap::DevUhid;
use linuxhello_dbus::confinement::{enforced, own_label};
use zbus::connection::Builder;

/// The AppArmor profile the helper must run under.
const PROFILE: &str = "linuxhello-ctap";

/// Reads `/etc/passwd`, whose users `CreateKey` may name. A short read of a local file, made on
/// each `CreateKey`; the helper serves one call at a time.
fn read_passwd() -> String {
    std::fs::read_to_string("/etc/passwd").unwrap_or_default()
}

/// Refuses to run unconfined, then serves the interface until the process is stopped. The unit
/// checks the profile too, before the start; this check also covers a start outside the unit
/// (AGENTS.md invariant 3).
fn main() -> ExitCode {
    match own_label() {
        Some(label) if enforced(&label, PROFILE) => {}
        label => {
            eprintln!(
                "linuxhello-ctap: refusing to run: the AppArmor profile {PROFILE} does not enforce \
                 this process (label: {})",
                label.as_deref().map_or("none", str::trim)
            );
            return ExitCode::FAILURE;
        }
    }
    let result = futures_lite::future::block_on(async {
        let builder = Builder::system();
        let _connection = serve_keys(builder, DevUhid, read_passwd).await?;
        // The keys live as long as the connection's object, that is, until the process ends.
        std::future::pending::<()>().await;
        Ok::<(), zbus::Error>(())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "linuxhello-ctap: cannot serve {}: {e}",
                linuxhello_ctap::bus::CTAP_BUS_NAME
            );
            ExitCode::FAILURE
        }
    }
}
