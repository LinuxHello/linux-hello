//! The system-bus policy of the uhid helper (`security/dbus/io.github.LinuxHello.Ctap1.conf`)
//! enforced by a real, private `dbus-daemon` (ADR-0030; #552, property P-59). The bus runs with the
//! default rules of the system bus (method calls and name ownership denied, signals allowed) and
//! the policy file included after them, as `system.conf` does. The file names the helper's account
//! `linuxhello-ctap` and the Agent's account `linuxhello`; each test swaps those names for the
//! current user or for `nobody`, so one uid plays every role. Needs the `dbus-daemon` binary
//! (package `dbus-daemon`); each test prints `SKIPPED:` and passes when it is missing.

use std::io::{self, BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use futures_lite::StreamExt;
use linuxhello_ctap::bus::{serve, CTAP_BUS_NAME, CTAP_INTERFACE, CTAP_OBJECT_PATH};
use linuxhello_ctap::{Keys, Uhid};
use zbus::connection::Builder;
use zbus::{Connection, DBusError, Message, MessageStream};

/// The policy file of the repository.
const POLICY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../security/dbus/io.github.LinuxHello.Ctap1.conf"
);

/// The `/etc/passwd` text the helper sees: root only, so `CreateKey` of any other uid gets the
/// helper's own `InvalidArgument` and no key is made.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n";

/// The bus's own refusal.
const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// A stand-in for `/dev/uhid` that refuses every open; these tests never reach it.
struct NoUhid;

impl Uhid for NoUhid {
    type Device = io::Sink;
    fn open(&self) -> io::Result<io::Sink> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}

/// A private bus with the policy, which lives as long as this value.
struct Daemon {
    /// The `dbus-daemon` process.
    child: Child,
    /// Its address.
    address: String,
    /// The configuration files, removed on drop.
    _scratch: tempfile::TempDir,
}

impl Drop for Daemon {
    /// Stops the bus.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The name of the current user.
fn my_name() -> String {
    let output = Command::new("id").arg("-un").output().expect("run id");
    String::from_utf8(output.stdout)
        .expect("a user name")
        .trim()
        .to_string()
}

/// Starts a private bus with the default rules of the system bus and the policy file included
/// after them, or none when `dbus-daemon` is not installed. `helper` replaces `linuxhello-ctap`
/// and `agent` replaces `linuxhello` in the file. When `me_may_own` is set, the current user may
/// also own the helper's name through a separate policy that grants nothing else.
fn bus(helper: &str, agent: &str, me_may_own: bool) -> Option<Daemon> {
    let scratch = tempfile::tempdir().expect("a scratch directory");
    let policy = std::fs::read_to_string(POLICY)
        .expect("the policy file")
        .replace("user=\"linuxhello-ctap\"", &format!("user=\"{helper}\""))
        .replace("user=\"linuxhello\"", &format!("user=\"{agent}\""));
    let policy_path = scratch.path().join("ctap.conf");
    std::fs::write(&policy_path, policy).expect("write the policy");
    let extra = if me_may_own {
        format!(
            "<policy user=\"{}\"><allow own=\"{CTAP_BUS_NAME}\"/></policy>",
            my_name()
        )
    } else {
        String::new()
    };
    let config = format!(
        r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <listen>unix:tmpdir={dir}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus"/>
  </policy>
  <include>{policy}</include>
  {extra}
</busconfig>
"#,
        dir = scratch.path().display(),
        policy = policy_path.display(),
    );
    let config_path = scratch.path().join("bus.conf");
    std::fs::write(&config_path, config).expect("write the bus configuration");
    let Ok(mut child) = Command::new("dbus-daemon")
        .arg(format!("--config-file={}", config_path.display()))
        .args(["--nofork", "--print-address=1"])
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
    Some(Daemon {
        child,
        address: address.trim().to_string(),
        _scratch: scratch,
    })
}

/// Runs a future to completion.
fn run<F: std::future::Future>(future: F) -> F::Output {
    futures_lite::future::block_on(future)
}

/// Serves the helper's interface on the bus.
async fn helper(daemon: &Daemon) -> zbus::Result<Connection> {
    serve(
        Builder::address(daemon.address.as_str()),
        Keys::new(NoUhid),
        || PASSWD.to_string(),
    )
    .await
}

/// A client connection.
async fn connect(daemon: &Daemon) -> Connection {
    Builder::address(daemon.address.as_str())
        .build()
        .await
        .expect("connect")
}

/// Calls `member` of the helper's interface with a uid.
async fn call_uid(client: &Connection, member: &str, uid: u32) -> zbus::Result<Message> {
    client
        .call_method(
            Some(CTAP_BUS_NAME),
            CTAP_OBJECT_PATH,
            Some(CTAP_INTERFACE),
            member,
            &(uid,),
        )
        .await
}

/// Calls `member` of another `interface` on the helper's object with no arguments.
async fn call_other(client: &Connection, interface: &str, member: &str) -> zbus::Result<Message> {
    client
        .call_method(
            Some(CTAP_BUS_NAME),
            CTAP_OBJECT_PATH,
            Some(interface),
            member,
            &(),
        )
        .await
}

/// The name of the D-Bus error a call failed with, or none if it succeeded.
fn error_name(result: &zbus::Result<Message>) -> Option<String> {
    match result {
        Ok(_) => None,
        Err(zbus::Error::MethodError(name, _, _)) => Some(name.to_string()),
        Err(zbus::Error::FDO(e)) => Some(e.name().to_string()),
        Err(other) => Some(format!("{other:?}")),
    }
}

/// Whether the bus let a call through to the helper: it answered, with success or its own error.
fn reached(result: &zbus::Result<Message>) -> bool {
    error_name(result).is_none_or(|name| name.starts_with("io.github.LinuxHello.Error."))
}

#[test]
fn only_the_helpers_account_may_own_the_name() {
    let Some(daemon) = bus(&my_name(), "nobody", false) else {
        return;
    };
    let served = run(helper(&daemon));
    assert!(
        served.is_ok(),
        "the helper's account owns the name: {served:?}"
    );

    let Some(daemon) = bus("nobody", &my_name(), false) else {
        return;
    };
    assert!(
        run(helper(&daemon)).is_err(),
        "any other account, the Agent's included, must be refused the name"
    );
}

#[test]
fn the_agents_account_may_call_create_key_and_remove_key() {
    let Some(daemon) = bus("nobody", &my_name(), true) else {
        return;
    };
    run(async {
        let _helper = helper(&daemon).await.expect("serve the helper");
        let agent = connect(&daemon).await;
        let created = call_uid(&agent, "CreateKey", 1000).await;
        assert_eq!(
            error_name(&created).as_deref(),
            Some("io.github.LinuxHello.Error.InvalidArgument"),
            "the call reached the helper, which knows no uid 1000 here"
        );
        let removed = call_uid(&agent, "RemoveKey", 1000).await;
        assert!(
            reached(&removed),
            "RemoveKey must reach the helper, not be refused by the bus"
        );
    });
}

#[test]
fn any_other_account_is_refused_by_the_bus() {
    // The helper's account is not the caller's here, and neither is the Agent's.
    let Some(daemon) = bus("nobody", "nobody", true) else {
        return;
    };
    run(async {
        let _helper = helper(&daemon).await.expect("serve the helper");
        let someone = connect(&daemon).await;
        for member in ["CreateKey", "RemoveKey"] {
            let refused = call_uid(&someone, member, 1000).await;
            assert_eq!(
                error_name(&refused).as_deref(),
                Some(ACCESS_DENIED),
                "{member}"
            );
        }
        let introspect = call_other(
            &someone,
            "org.freedesktop.DBus.Introspectable",
            "Introspect",
        )
        .await;
        assert_eq!(error_name(&introspect).as_deref(), Some(ACCESS_DENIED));
    });
}

#[test]
fn the_helpers_own_account_may_not_call_it() {
    // A second process of the helper's account is no Agent.
    let Some(daemon) = bus(&my_name(), "nobody", false) else {
        return;
    };
    run(async {
        let _helper = helper(&daemon).await.expect("serve the helper");
        let same_account = connect(&daemon).await;
        let refused = call_uid(&same_account, "CreateKey", 1000).await;
        assert_eq!(error_name(&refused).as_deref(), Some(ACCESS_DENIED));
    });
}

#[test]
fn the_agent_may_introspect_and_ping_but_not_read_properties() {
    let Some(daemon) = bus("nobody", &my_name(), true) else {
        return;
    };
    run(async {
        let _helper = helper(&daemon).await.expect("serve the helper");
        let agent = connect(&daemon).await;
        let introspect =
            call_other(&agent, "org.freedesktop.DBus.Introspectable", "Introspect").await;
        assert!(introspect.is_ok(), "{introspect:?}");
        let ping = call_other(&agent, "org.freedesktop.DBus.Peer", "Ping").await;
        assert!(ping.is_ok(), "{ping:?}");
        let properties = agent
            .call_method(
                Some(CTAP_BUS_NAME),
                CTAP_OBJECT_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "GetAll",
                &(CTAP_INTERFACE,),
            )
            .await;
        assert_eq!(error_name(&properties).as_deref(), Some(ACCESS_DENIED));
    });
}

/// Whether a signal of `interface`, sent by this process, reaches a listener.
async fn signal_is_heard(daemon: &Daemon, interface: &str) -> bool {
    let (sender, listener) = (connect(daemon).await, connect(daemon).await);
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface(interface)
        .build()
        .expect("a valid match rule");
    let mut heard = MessageStream::for_match_rule(rule, &listener, None)
        .await
        .expect("listen");
    sender
        .emit_signal(
            None::<&str>,
            CTAP_OBJECT_PATH,
            interface,
            "KeyCreated",
            &(1000_u32,),
        )
        .await
        .expect("send");
    futures_lite::future::or(async { heard.next().await.is_some() }, async {
        async_io::Timer::after(Duration::from_millis(600)).await;
        false
    })
    .await
}

#[test]
fn nobody_sends_a_signal_of_the_helpers_interface() {
    // The interface has no signals; a forged one would tell the Agent something false. Even the
    // helper's and the Agent's accounts are refused.
    let Some(daemon) = bus(&my_name(), &my_name(), false) else {
        return;
    };
    run(async {
        assert!(
            signal_is_heard(&daemon, "org.example.NotTheHelper").await,
            "a signal of another interface is heard, so the listener works"
        );
        assert!(
            !signal_is_heard(&daemon, CTAP_INTERFACE).await,
            "a forged signal of the helper's interface must not reach anyone"
        );
    });
}
