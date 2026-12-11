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

/// The runners of the keys on the bus (#576): each key's runner calls a fake `Agent1`, served on a
/// second connection that owns `io.github.LinuxHello.Agent1`, and the Agent's `CtapStatus`
/// reaches the key that waits for it.
mod agent {
    use std::collections::HashMap;
    use std::io::{self, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use ciborium::Value as C;
    use linuxhello_ctap::bus::serve_keys;
    use linuxhello_ctap::ctap2::{GET_ASSERTION, GET_INFO, MAKE_CREDENTIAL};
    use linuxhello_ctap::ctaphid::{
        self, BROADCAST, CBOR, INIT, KEEPALIVE, KEEPALIVE_UP_NEEDED, REPORT_LEN,
    };
    use linuxhello_ctap::{destroy_event, uhid, Split, Uhid};
    use linuxhello_dbus::ctap_status::WAITS_FOR_USER;
    use linuxhello_dbus::{AGENT_BUS_NAME, AGENT_INTERFACE, AGENT_OBJECT_PATH, SIGNAL_CTAP_STATUS};
    use zbus::connection::Builder;
    use zbus::{Connection, OwnedVariant, Variant};

    use super::{run, Daemon, PASSWD};

    /// Waits up to five seconds for `done`.
    fn wait_for(done: impl Fn() -> bool) {
        let until = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < until, "timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// A `UHID_OUTPUT` record carrying `report`, as the kernel writes it when a browser writes to
    /// the key.
    fn output(report: &[u8; REPORT_LEN]) -> Vec<u8> {
        let mut e = vec![0u8; uhid::READ_LEN];
        e[..4].copy_from_slice(&6u32.to_le_bytes());
        e[5..5 + REPORT_LEN].copy_from_slice(report);
        e[4100..4102].copy_from_slice(&65u16.to_le_bytes());
        e
    }

    /// A `UHID_STOP` record.
    fn stop_record() -> Vec<u8> {
        let mut e = vec![0u8; uhid::READ_LEN];
        e[..4].copy_from_slice(&3u32.to_le_bytes());
        e
    }

    /// A CTAP2 `getAssertion` message.
    fn get_assertion() -> Vec<u8> {
        let body = C::Map(vec![
            (C::from(1), C::Text("example.com".into())),
            (C::from(2), C::Bytes(vec![1; 32])),
        ]);
        let mut out = vec![GET_ASSERTION];
        ciborium::ser::into_writer(&body, &mut out).expect("encodes");
        out
    }

    /// A CTAP2 `makeCredential` message.
    fn make_credential() -> Vec<u8> {
        let text = |s: &str| C::Text(s.into());
        let body = C::Map(vec![
            (C::from(1), C::Bytes(vec![1; 32])),
            (C::from(2), C::Map(vec![(text("id"), text("example.com"))])),
            (C::from(3), C::Map(vec![(text("id"), C::Bytes(vec![9; 8]))])),
            (
                C::from(4),
                C::Array(vec![C::Map(vec![
                    (text("type"), text("public-key")),
                    (text("alg"), C::from(-7)),
                ])]),
            ),
        ]);
        let mut out = vec![MAKE_CREDENTIAL];
        ciborium::ser::into_writer(&body, &mut out).expect("encodes");
        out
    }

    /// One file of the fake `/dev/uhid`: what the key wrote, and the kernel's side of its reads.
    struct File {
        writes: Mutex<Vec<Vec<u8>>>,
        kernel: Mutex<Sender<Vec<u8>>>,
        records: Mutex<Option<Receiver<Vec<u8>>>>,
    }

    impl File {
        fn writes(&self) -> Vec<Vec<u8>> {
            self.writes.lock().expect("lock").clone()
        }

        /// Writes the message `cmd`/`data` on channel `cid` to the key, as a browser would.
        fn send(&self, cid: u32, cmd: u8, data: &[u8]) {
            for report in ctaphid::frames(cid, cmd, data).expect("fits") {
                self.kernel
                    .lock()
                    .expect("lock")
                    .send(output(&report))
                    .expect("reader is up");
            }
        }

        /// The reports the key sent back.
        fn reports(&self) -> Vec<[u8; REPORT_LEN]> {
            let empty = uhid::input2(&[0; REPORT_LEN]);
            self.writes()
                .iter()
                .filter(|w| w.len() == empty.len() && w[..6] == empty[..6])
                .map(|w| {
                    let mut r = [0u8; REPORT_LEN];
                    r.copy_from_slice(&w[6..6 + REPORT_LEN]);
                    r
                })
                .collect()
        }

        /// The keep-alive statuses the key sent on channel `cid`.
        fn keepalives(&self, cid: u32) -> Vec<u8> {
            self.reports()
                .iter()
                .filter(|r| r[..4] == cid.to_be_bytes() && r[4] == KEEPALIVE)
                .map(|r| r[7])
                .collect()
        }

        /// The CTAP2 status bytes of the `CTAPHID_CBOR` answers on channel `cid`.
        fn cbor_statuses(&self, cid: u32) -> Vec<u8> {
            self.reports()
                .iter()
                .filter(|r| r[..4] == cid.to_be_bytes() && r[4] == CBOR)
                .map(|r| r[7])
                .collect()
        }

        /// Opens a channel with `CTAPHID_INIT` and returns its number.
        fn init(&self) -> u32 {
            let before = self.reports().len();
            self.send(BROADCAST, INIT, &[7; 8]);
            wait_for(|| self.reports().len() > before);
            let answer = self.reports()[before];
            assert_eq!(answer[4], INIT);
            u32::from_be_bytes([answer[15], answer[16], answer[17], answer[18]])
        }
    }

    /// A fake `/dev/uhid` whose files split into a reader and a writer.
    #[derive(Clone, Default)]
    struct SharedUhid {
        files: Arc<Mutex<Vec<Arc<File>>>>,
    }

    impl SharedUhid {
        fn file(&self, i: usize) -> Arc<File> {
            Arc::clone(&self.files.lock().expect("lock")[i])
        }
    }

    struct Writer(Arc<File>);

    impl Write for Writer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.writes.lock().expect("lock").push(buf.to_vec());
            if buf == destroy_event().as_slice() {
                let _ = self.0.kernel.lock().expect("lock").send(stop_record());
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Reader(Receiver<Vec<u8>>);

    impl Read for Reader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.0.recv() {
                Ok(record) => {
                    buf[..record.len()].copy_from_slice(&record);
                    Ok(record.len())
                }
                Err(_) => Ok(0),
            }
        }
    }

    impl Split for Writer {
        type Reader = Reader;
        type Writer = Writer;
        fn split(&self) -> io::Result<(Reader, Writer)> {
            let records = self.0.records.lock().expect("lock").take();
            let records = records.ok_or_else(|| io::Error::other("split twice"))?;
            Ok((Reader(records), Writer(Arc::clone(&self.0))))
        }
    }

    impl Uhid for SharedUhid {
        type Device = Writer;
        fn open(&self) -> io::Result<Writer> {
            let (kernel, records) = mpsc::channel();
            let file = Arc::new(File {
                writes: Mutex::new(Vec::new()),
                kernel: Mutex::new(kernel),
                records: Mutex::new(Some(records)),
            });
            self.files.lock().expect("lock").push(Arc::clone(&file));
            Ok(Writer(file))
        }
    }

    /// A call the fake Agent received.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        GetInfo(u32),
        MakeCredential(u32, u32),
        GetAssertion(u32, u32),
        Cancel(u32, u32),
    }

    /// The fake `Agent1`: records each call. `CtapGetAssertion` waits until released;
    /// `CtapMakeCredential` fails with a D-Bus error.
    #[derive(Clone, Default)]
    struct FakeAgent {
        calls: Arc<Mutex<Vec<Call>>>,
        released: Arc<AtomicBool>,
    }

    impl FakeAgent {
        fn calls(&self) -> Vec<Call> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[zbus::interface(name = "io.github.LinuxHello.Agent1")]
    impl FakeAgent {
        fn ctap_get_info(&self, uid: u32) -> HashMap<String, OwnedVariant> {
            self.calls.lock().expect("lock").push(Call::GetInfo(uid));
            let owned = |v: Variant<'static>| OwnedVariant::try_from(v).expect("owned");
            HashMap::from([
                (
                    "versions".to_string(),
                    owned(Variant::from(vec!["FIDO_2_0".to_string()])),
                ),
                ("aaguid".to_string(), owned(Variant::from(vec![0u8; 16]))),
            ])
        }

        fn ctap_make_credential(
            &self,
            uid: u32,
            request: u32,
            _params: HashMap<String, OwnedVariant>,
        ) -> zbus::fdo::Result<(u8, HashMap<String, OwnedVariant>)> {
            self.calls
                .lock()
                .expect("lock")
                .push(Call::MakeCredential(uid, request));
            Err(zbus::fdo::Error::Failed("the fake refuses".to_string()))
        }

        async fn ctap_get_assertion(
            &self,
            uid: u32,
            request: u32,
            _params: HashMap<String, OwnedVariant>,
        ) -> (u8, HashMap<String, OwnedVariant>) {
            self.calls
                .lock()
                .expect("lock")
                .push(Call::GetAssertion(uid, request));
            while !self.released.load(Ordering::SeqCst) {
                async_io::Timer::after(Duration::from_millis(10)).await;
            }
            (0x2E, HashMap::new())
        }

        fn ctap_cancel(&self, uid: u32, request: u32) {
            self.calls
                .lock()
                .expect("lock")
                .push(Call::Cancel(uid, request));
        }
    }

    /// The helper with runners on the private bus, the fake Agent on its own connection, and a
    /// client that creates keys. Keep all three connections alive.
    struct Setup {
        helper: Connection,
        agent_bus: Connection,
        client: Connection,
        agent: FakeAgent,
        uhid: SharedUhid,
    }

    fn setup(daemon: &Daemon) -> Setup {
        run(async {
            let agent = FakeAgent::default();
            let agent_bus = Builder::address(daemon.address.as_str())
                .name(AGENT_BUS_NAME)
                .serve_at(AGENT_OBJECT_PATH, agent.clone())
                .build()
                .await
                .expect("serve the fake Agent");
            let uhid = SharedUhid::default();
            let helper = serve_keys(
                Builder::address(daemon.address.as_str()),
                uhid.clone(),
                || PASSWD.to_string(),
            )
            .await
            .expect("serve the keys");
            let client = Builder::address(daemon.address.as_str())
                .build()
                .await
                .expect("connect");
            Setup {
                helper,
                agent_bus,
                client,
                agent,
                uhid,
            }
        })
    }

    impl Setup {
        /// Creates the key of `uid` and returns its file.
        fn key(&self, uid: u32, index: usize) -> Arc<File> {
            super::call(&self.client, "CreateKey", uid).expect("CreateKey");
            self.uhid.file(index)
        }

        /// Sends `CtapStatus(request, status)` to the helper alone, from `from`.
        fn status(&self, from: &Connection, request: u32, status: u8) {
            let helper = self.helper.unique_name().expect("a unique name").to_owned();
            run(from.emit_signal(
                Some(helper),
                AGENT_OBJECT_PATH,
                AGENT_INTERFACE,
                SIGNAL_CTAP_STATUS,
                &(request, status),
            ))
            .expect("emit");
        }

        fn release(&self) {
            self.agent.released.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_runner_calls_the_agent_for_the_keys_uid() {
        let Some(daemon) = Daemon::start() else {
            return;
        };
        let s = setup(&daemon);
        let file = s.key(1000, 0);
        let cid = file.init();
        file.send(cid, CBOR, &[GET_INFO]);
        wait_for(|| file.cbor_statuses(cid) == vec![0x00]);
        assert_eq!(s.agent.calls(), vec![Call::GetInfo(1000)]);
    }

    #[test]
    fn a_ctap_status_from_the_agent_reaches_the_key() {
        let Some(daemon) = Daemon::start() else {
            return;
        };
        let s = setup(&daemon);
        let file = s.key(1000, 0);
        let cid = file.init();
        file.send(cid, CBOR, &get_assertion());
        wait_for(|| matches!(s.agent.calls().as_slice(), [Call::GetAssertion(1000, _)]));
        let Call::GetAssertion(_, request) = s.agent.calls()[0] else {
            unreachable!()
        };
        s.status(&s.agent_bus, request, WAITS_FOR_USER);
        wait_for(|| file.keepalives(cid).contains(&KEEPALIVE_UP_NEEDED));
        s.release();
        wait_for(|| file.cbor_statuses(cid) == vec![0x2E]);
    }

    #[test]
    fn a_ctap_status_from_another_sender_is_dropped() {
        let Some(daemon) = Daemon::start() else {
            return;
        };
        let s = setup(&daemon);
        let file = s.key(1000, 0);
        let cid = file.init();
        file.send(cid, CBOR, &get_assertion());
        wait_for(|| matches!(s.agent.calls().as_slice(), [Call::GetAssertion(1000, _)]));
        let Call::GetAssertion(_, request) = s.agent.calls()[0] else {
            unreachable!()
        };
        // The client does not own Agent1: its signal must change nothing.
        s.status(&s.client, request, WAITS_FOR_USER);
        thread::sleep(Duration::from_millis(500));
        assert!(
            !file.keepalives(cid).contains(&KEEPALIVE_UP_NEEDED),
            "a signal from another sender reached the key"
        );
        s.release();
        wait_for(|| file.cbor_statuses(cid) == vec![0x2E]);
    }

    #[test]
    fn an_agent_error_is_0x7f_to_the_browser() {
        let Some(daemon) = Daemon::start() else {
            return;
        };
        let s = setup(&daemon);
        let file = s.key(1000, 0);
        let cid = file.init();
        file.send(cid, CBOR, &make_credential());
        wait_for(|| file.cbor_statuses(cid) == vec![0x7F]);
        assert!(matches!(
            s.agent.calls().as_slice(),
            [Call::MakeCredential(1000, _)]
        ));
    }
}
