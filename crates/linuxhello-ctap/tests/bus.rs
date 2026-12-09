//! The interface `io.github.LinuxHello.Ctap1` of the uhid helper on a real, private `dbus-daemon`,
//! with a stand-in for `/dev/uhid` that records what the helper opens and writes (ADR-0030; #543).
//! Who may call is the bus policy's job (#552) and is not tested here. Needs the `dbus-daemon`
//! binary (package `dbus-daemon`); each test prints `SKIPPED:` and passes when it is missing.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use linuxhello_ctap::bus::{serve, CTAP_BUS_NAME, CTAP_INTERFACE, CTAP_OBJECT_PATH};
use linuxhello_ctap::{Keys, Uhid, CREATE2_LEN, UNIQ_PREFIX};
use zbus::connection::Builder;
use zbus::{Connection, DBusError, Message};

/// The `/etc/passwd` text the helper sees in these tests: root, and two users, 1000 and 1001.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                      anna:x:1000:1000:Anna:/home/anna:/bin/bash\n\
                      bo:x:1001:1001:Bo:/home/bo:/bin/bash\n";

/// A private message bus that lives as long as this value.
struct Daemon {
    /// The `dbus-daemon` process.
    child: Child,
    /// Its address.
    address: String,
}

impl Daemon {
    /// Starts a private session-style bus, or none when `dbus-daemon` is not installed.
    fn start() -> Option<Self> {
        let Ok(mut child) = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
        else {
            eprintln!("SKIPPED: dbus-daemon is not installed");
            return None;
        };
        let stdout = child.stdout.take().expect("the daemon's stdout is piped");
        let mut address = String::new();
        BufReader::new(stdout)
            .read_line(&mut address)
            .expect("the daemon prints its address");
        Some(Self {
            child,
            address: address.trim().to_string(),
        })
    }
}

impl Drop for Daemon {
    /// Stops the bus.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What one stand-in file saw.
#[derive(Default)]
struct Seen {
    /// Every write, in order.
    writes: Vec<Vec<u8>>,
    /// Whether the file was closed.
    closed: bool,
}

/// A stand-in for `/dev/uhid`: records each file it opens, or fails every open.
#[derive(Clone, Default)]
struct FakeUhid {
    /// The files opened so far.
    files: Arc<Mutex<Vec<Arc<Mutex<Seen>>>>>,
    /// Whether every open fails, as when the helper may not open `/dev/uhid`.
    refuse: bool,
}

/// One stand-in file.
struct FakeDevice(Arc<Mutex<Seen>>);

impl Write for FakeDevice {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().writes.push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for FakeDevice {
    fn drop(&mut self) {
        self.0.lock().unwrap().closed = true;
    }
}

impl Uhid for FakeUhid {
    type Device = FakeDevice;
    fn open(&self) -> io::Result<FakeDevice> {
        if self.refuse {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let seen = Arc::new(Mutex::new(Seen::default()));
        self.files.lock().unwrap().push(seen.clone());
        Ok(FakeDevice(seen))
    }
}

impl FakeUhid {
    /// How many files were opened.
    fn opened(&self) -> usize {
        self.files.lock().unwrap().len()
    }
    /// The `i`th file opened.
    fn file(&self, i: usize) -> Arc<Mutex<Seen>> {
        self.files.lock().unwrap()[i].clone()
    }
}

/// Runs a future to completion.
fn run<F: std::future::Future>(future: F) -> F::Output {
    futures_lite::future::block_on(future)
}

/// Serves the interface on the private bus with `uhid`, and returns the helper's connection (keep
/// it alive) and a client's.
fn helper(daemon: &Daemon, uhid: FakeUhid) -> (Connection, Connection) {
    run(async {
        let builder = Builder::address(daemon.address.as_str());
        let server = serve(builder, Keys::new(uhid), || PASSWD.to_string())
            .await
            .expect("serve the interface");
        let client = Builder::address(daemon.address.as_str())
            .build()
            .await
            .expect("connect");
        (server, client)
    })
}

/// Calls a method of the helper with a uid.
fn call(client: &Connection, member: &str, uid: u32) -> zbus::Result<Message> {
    run(client.call_method(
        Some(CTAP_BUS_NAME),
        CTAP_OBJECT_PATH,
        Some(CTAP_INTERFACE),
        member,
        &(uid,),
    ))
}

/// The name of the D-Bus error a call failed with.
fn error_name(result: &zbus::Result<Message>) -> Option<String> {
    match result {
        Err(zbus::Error::MethodError(name, _, _)) => Some(name.to_string()),
        Err(zbus::Error::FDO(e)) => Some(e.name().to_string()),
        _ => None,
    }
}

/// The `uniq` field of a `UHID_CREATE2` event (offset 196, 64 bytes), without its NULs.
fn uniq_of(event: &[u8]) -> String {
    String::from_utf8(
        event[196..260]
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect(),
    )
    .expect("text")
}

#[test]
fn create_key_makes_one_key_for_a_known_uid() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let uhid = FakeUhid::default();
    let (_server, client) = helper(&daemon, uhid.clone());
    call(&client, "CreateKey", 1000).expect("CreateKey succeeds");
    assert_eq!(uhid.opened(), 1);
    let file = uhid.file(0);
    let seen = file.lock().unwrap();
    assert_eq!(seen.writes.len(), 1);
    assert_eq!(seen.writes[0].len(), CREATE2_LEN);
    assert_eq!(uniq_of(&seen.writes[0]), format!("{UNIQ_PREFIX}1000"));
}

#[test]
fn create_key_twice_keeps_one_key() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let uhid = FakeUhid::default();
    let (_server, client) = helper(&daemon, uhid.clone());
    call(&client, "CreateKey", 1000).expect("first CreateKey");
    call(&client, "CreateKey", 1000).expect("second CreateKey");
    assert_eq!(uhid.opened(), 1);
}

#[test]
fn remove_key_removes_it_and_is_idempotent() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let uhid = FakeUhid::default();
    let (_server, client) = helper(&daemon, uhid.clone());
    call(&client, "CreateKey", 1001).expect("CreateKey");
    call(&client, "RemoveKey", 1001).expect("RemoveKey");
    {
        let file = uhid.file(0);
        let seen = file.lock().unwrap();
        assert!(seen.closed, "the key's file is closed");
        assert_eq!(seen.writes.last().unwrap(), &1u32.to_le_bytes().to_vec());
    }
    call(&client, "RemoveKey", 1001).expect("a second RemoveKey");
    assert_eq!(uhid.opened(), 1);
}

#[test]
fn a_uid_that_names_no_user_is_refused() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let uhid = FakeUhid::default();
    let (_server, client) = helper(&daemon, uhid.clone());
    for (uid, case) in [(4242, "a uid with no user"), (0, "root")] {
        let result = call(&client, "CreateKey", uid);
        assert_eq!(
            error_name(&result).as_deref(),
            Some("io.github.LinuxHello.Error.InvalidArgument"),
            "{case}"
        );
    }
    assert_eq!(uhid.opened(), 0);
}

#[test]
fn a_failure_to_open_uhid_is_unavailable() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let uhid = FakeUhid {
        refuse: true,
        ..FakeUhid::default()
    };
    let (_server, client) = helper(&daemon, uhid.clone());
    let result = call(&client, "CreateKey", 1000);
    assert_eq!(
        error_name(&result).as_deref(),
        Some("io.github.LinuxHello.Error.Unavailable")
    );
    // No key exists: a later RemoveKey has nothing to remove and opens nothing.
    call(&client, "RemoveKey", 1000).expect("RemoveKey");
    assert_eq!(uhid.opened(), 0);
}

#[test]
fn no_key_exists_until_asked() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let uhid = FakeUhid::default();
    let (_server, _client) = helper(&daemon, uhid.clone());
    assert_eq!(uhid.opened(), 0);
}
