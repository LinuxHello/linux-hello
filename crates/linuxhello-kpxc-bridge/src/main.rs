//! linuxhello-kpxc-bridge: skeleton of the daemon. The library beside it reads and writes the passkey
//! database; nothing serves it to the Agent yet (#659).
//!
//! C4 container: `kpxcBridge` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

#![forbid(unsafe_code)]

fn main() {
    println!(
        "linuxhello-kpxc-bridge {} (skeleton, bus name {})",
        env!("CARGO_PKG_VERSION"),
        linuxhello_dbus::AGENT_BUS_NAME
    );
}
