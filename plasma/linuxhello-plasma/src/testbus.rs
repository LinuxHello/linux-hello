//! A private message bus for the tests of this crate. Needs the `dbus-daemon` binary.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

/// A private bus daemon that is stopped when the value is dropped.
pub(crate) struct Daemon {
    /// The `dbus-daemon` process.
    child: Child,
    /// Its address.
    pub(crate) address: String,
}

impl Daemon {
    /// Starts a bus with the default session configuration.
    pub(crate) fn start() -> Self {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon must be installed to run this test");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        Self {
            child,
            address: line.trim().to_string(),
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
