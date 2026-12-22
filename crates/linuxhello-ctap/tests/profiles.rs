//! The confinement files of the uhid helper in `security/`: its systemd unit, its AppArmor profile
//! and its account (ADR-0030, spike 0121; #542). The tests read the files and check what they grant
//! and refuse; the last one also runs the real parsers (`systemd-analyze verify`,
//! `apparmor_parser -Q`) when they are installed.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

/// The directory `security/` of the repository.
const SECURITY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../security");

/// The text of a file under `security/`.
fn read(relative: &str) -> String {
    std::fs::read_to_string(Path::new(SECURITY).join(relative))
        .unwrap_or_else(|e| panic!("{relative}: {e}"))
}

/// The `[Service]` settings of the unit: every value of each key.
fn service() -> HashMap<String, Vec<String>> {
    let mut settings: HashMap<String, Vec<String>> = HashMap::new();
    let mut in_section = false;
    for line in read("systemd/linuxhello-ctap.service").lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line == "[Service]";
        } else if in_section && !line.starts_with('#') && !line.is_empty() {
            if let Some((key, value)) = line.split_once('=') {
                settings
                    .entry(key.trim().to_string())
                    .or_default()
                    .push(value.trim().to_string());
            }
        }
    }
    settings
}

/// The one value of a setting; fails if it is missing or set more than once.
fn only(settings: &HashMap<String, Vec<String>>, key: &str) -> String {
    match settings.get(key).map(Vec::as_slice) {
        Some([value]) => value.clone(),
        other => panic!("{key} must be set exactly once, found {other:?}"),
    }
}

/// The non-comment lines of the AppArmor profile, trimmed.
fn rules() -> Vec<String> {
    read("apparmor/linuxhello-ctap")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_helper_runs_as_its_own_user_with_no_privileges() {
    let unit = service();
    assert_eq!(only(&unit, "User"), "linuxhello-ctap");
    assert_eq!(only(&unit, "Group"), "linuxhello-ctap");
    assert_eq!(only(&unit, "NoNewPrivileges"), "yes");
    assert_eq!(only(&unit, "CapabilityBoundingSet"), "");
    assert_eq!(only(&unit, "AmbientCapabilities"), "");
    assert_eq!(only(&unit, "PrivateNetwork"), "yes");
    assert_eq!(only(&unit, "RestrictAddressFamilies"), "AF_UNIX");
    assert_eq!(only(&unit, "ProtectSystem"), "strict");
    assert_eq!(only(&unit, "ProtectHome"), "yes");
    assert_eq!(only(&unit, "MemoryDenyWriteExecute"), "yes");
    assert_eq!(only(&unit, "LimitCORE"), "0");
    // In no other group: not the Agent's, not tss.
    assert!(
        !unit.contains_key("SupplementaryGroups"),
        "{:?}",
        unit.get("SupplementaryGroups")
    );
}

#[test]
fn the_helper_may_open_uhid_and_no_other_device() {
    let unit = service();
    assert_eq!(only(&unit, "DevicePolicy"), "closed");
    assert_eq!(only(&unit, "DeviceAllow"), "/dev/uhid rw");
}

#[test]
fn the_helper_refuses_to_start_unless_apparmor_enforces_its_profile() {
    let unit = service();
    let pre = only(&unit, "ExecStartPre");
    assert!(pre.starts_with('+'), "runs as root: {pre}");
    assert!(pre.contains("linuxhello-ctap (enforce)"), "{pre}");
    assert!(
        pre.contains("/sys/kernel/security/apparmor/profiles"),
        "{pre}"
    );
    assert_eq!(only(&unit, "AppArmorProfile"), "linuxhello-ctap");
    assert_eq!(
        only(&unit, "ExecStart"),
        "/usr/libexec/linuxhello/linuxhello-ctap"
    );
}

/// A permanent fault, such as a profile that is not enforced, must not restart the helper every
/// second for ever (review finding R-29, #371).
#[test]
fn the_unit_backs_off_instead_of_restarting_every_second() {
    let unit = service();
    assert_eq!(only(&unit, "Restart"), "on-failure");
    assert_eq!(only(&unit, "RestartSec"), "1");
    assert_eq!(only(&unit, "RestartSteps"), "5");
    assert_eq!(only(&unit, "RestartMaxDelaySec"), "60");
}

#[test]
fn the_profile_grants_uhid_and_nothing_else() {
    let rules = rules();
    assert!(
        rules
            .iter()
            .any(|r| r
                .starts_with("profile linuxhello-ctap /usr/libexec/linuxhello/linuxhello-ctap ")),
        "{rules:?}"
    );
    assert!(rules.iter().any(|r| r == "/dev/uhid rw,"), "{rules:?}");
    let devices: Vec<&String> = rules.iter().filter(|r| r.starts_with("/dev/")).collect();
    assert_eq!(devices, ["/dev/uhid rw,"]);
}

#[test]
fn the_profile_has_no_network_no_capability_no_tracing_no_tpm_and_no_homes() {
    let rules = rules();
    for expected in [
        "deny network inet,",
        "deny network inet6,",
        "deny capability,",
        "deny ptrace,",
        "deny /dev/tpm* rwklx,",
        "deny /home/** rwklx,",
        "deny /root/** rwklx,",
        "deny /var/lib/linuxhello/** rwklx,",
    ] {
        assert!(rules.iter().any(|r| r == expected), "missing {expected}");
    }
    // The only network is the system bus's unix stream socket (#555).
    let network: Vec<&String> = rules.iter().filter(|r| r.starts_with("network")).collect();
    assert_eq!(network, ["network unix stream,"]);
    for expected in [
        "deny unix (connect, send) peer=(addr=@**),",
        "deny unix (listen) addr=@**,",
    ] {
        assert!(rules.iter().any(|r| r == expected), "missing {expected}");
    }
}

/// The helper serves `io.github.LinuxHello.Ctap1` on the system bus (ADR-0030; #555): systemd
/// counts it as started once it owns the name.
#[test]
fn the_unit_is_started_when_the_helper_owns_its_bus_name() {
    let unit = service();
    assert_eq!(only(&unit, "Type"), "dbus");
    assert_eq!(only(&unit, "BusName"), "io.github.LinuxHello.Ctap1");
}

/// The profile's statements, each joined into one line. A statement ends with a comma, or is a
/// block's opening or closing brace.
fn statements() -> Vec<String> {
    let mut joined = Vec::new();
    let mut current = String::new();
    for rule in rules() {
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(&rule);
        if rule.ends_with(',') || rule.ends_with(" {") || rule == "}" {
            joined.push(std::mem::take(&mut current));
        }
    }
    joined
}

/// The bus socket, the helper's own name and interface, the few calls to the bus daemon that a
/// connection needs, and `/etc/passwd` to name a uid's user: nothing more (#555).
#[test]
fn the_profile_grants_the_system_bus_for_its_own_name_only() {
    let rules = rules();
    for expected in ["/run/dbus/system_bus_socket rw,", "/etc/passwd r,"] {
        assert!(rules.iter().any(|r| r == expected), "missing {expected}");
    }
    let dbus: Vec<String> = statements()
        .into_iter()
        .filter(|s| s.starts_with("dbus"))
        .collect();
    assert_eq!(
        dbus,
        [
            "dbus bind bus=system name=io.github.LinuxHello.Ctap1,",
            "dbus (send, receive) bus=system path=/io/github/LinuxHello/Ctap1 \
             interface=io.github.LinuxHello.Ctap1,",
            "dbus (send, receive) bus=system path=/io/github/LinuxHello/Ctap1 \
             interface=org.freedesktop.DBus.{Introspectable,Peer},",
            "dbus send bus=system path=/org/freedesktop/DBus interface=org.freedesktop.DBus \
             member={Hello,RequestName,ReleaseName,AddMatch,RemoveMatch,GetNameOwner} \
             peer=(name=org.freedesktop.DBus),",
            AGENT_SEND,
            AGENT_RECEIVE,
        ]
    );
}

/// The helper's rule for calling the Agent (#576). The label is the Agent's profile, alone or, as
/// Ubuntu 26.04 starts a unit, stacked with `unconfined`; a rule that names the profile alone does
/// not match the stack (#663).
const AGENT_SEND: &str = "dbus send bus=system path=/io/github/LinuxHello/Agent1 \
     interface=io.github.LinuxHello.Agent1 \
     member={CtapGetInfo,CtapMakeCredential,CtapGetAssertion,CtapCancel} \
     peer=(name=io.github.LinuxHello.Agent1 label=\"linuxhello-agent{,//&unconfined}\"),";
/// The helper's rule for the Agent's `CtapStatus` signal (#576).
const AGENT_RECEIVE: &str = "dbus receive bus=system path=/io/github/LinuxHello/Agent1 \
     interface=io.github.LinuxHello.Agent1 member=CtapStatus \
     peer=(label=\"linuxhello-agent{,//&unconfined}\"),";

/// The helper calls the Agent's four `Ctap` members and receives its `CtapStatus`, only from the
/// Agent's profile; no other rule names the Agent (ADR-0033, #576).
#[test]
fn the_profile_lets_the_helper_call_the_agents_ctap_members_and_nothing_else() {
    let naming: Vec<String> = statements()
        .into_iter()
        .filter(|s| s.contains("Agent1"))
        .collect();
    assert_eq!(naming, [AGENT_SEND, AGENT_RECEIVE]);
}

#[test]
fn the_sysusers_entry_makes_a_user_with_no_login_in_no_other_group() {
    let text = read("systemd/linuxhello.sysusers");
    let line = text
        .lines()
        .find(|l| l.starts_with("u linuxhello-ctap "))
        .expect("a u line for linuxhello-ctap");
    assert!(line.contains("/usr/sbin/nologin"), "{line}");
    assert!(
        !text.lines().any(|l| l.starts_with("m linuxhello-ctap ")),
        "the helper's account is in no other group"
    );
}

/// Runs a tool, or says it is not installed and returns none.
fn run_tool(tool: &str, arguments: &[&str]) -> Option<(bool, String)> {
    let output = Command::new(tool).args(arguments).output().ok()?;
    let text = String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).to_string();
    Some((output.status.success(), text))
}

#[test]
fn the_unit_and_the_profile_pass_the_real_parsers() {
    let unit = Path::new(SECURITY).join("systemd/linuxhello-ctap.service");
    match run_tool(
        "systemd-analyze",
        &["verify", "--man=no", unit.to_str().unwrap()],
    ) {
        Some((_, text)) => {
            // Only what is said about this unit counts (the host's own units may complain), and
            // the binary is not installed where the unit says: that is the one allowed complaint.
            let others: Vec<&str> = text
                .lines()
                .filter(|l| {
                    l.contains("linuxhello-ctap.service") && !l.contains("is not executable")
                })
                .collect();
            assert!(others.is_empty(), "systemd-analyze: {others:?}");
        }
        None => eprintln!("SKIPPED: systemd-analyze is not installed"),
    }
    let profile = Path::new(SECURITY).join("apparmor/linuxhello-ctap");
    match run_tool("apparmor_parser", &["-Q", "-K", profile.to_str().unwrap()]) {
        Some((ok, text)) => assert!(ok, "apparmor_parser: {text}"),
        None => eprintln!("SKIPPED: apparmor_parser is not installed"),
    }
}
