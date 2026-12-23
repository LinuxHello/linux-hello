//! The files that start and confine the KeePassXC bridge (ADR-0035, amendment of 2026-12-22; #674):
//! the socket and the service `linuxhello-kpxc-bridge@`, the polkit rule that lets only the Agent
//! start the socket, and the AppArmor profile. The tests read the files. The rules are also run by
//! `node` against a stand-in for polkit, and the profile is read by the real parser; each of the two is
//! skipped, saying so, where its program is not installed. What the kernel and systemd make of the
//! files is checked in the test VMs.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A file below `security/`.
fn file(name: &str) -> PathBuf {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../security")).join(name)
}

fn text(name: &str) -> String {
    std::fs::read_to_string(file(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The one value of a setting in a unit; fails if it is missing or set more than once.
fn only(unit: &str, key: &str) -> String {
    let unit = text(&format!("systemd/linuxhello-kpxc-bridge@.{unit}"));
    let values: Vec<&str> = unit
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(name, _)| *name == key)
        .map(|(_, value)| value)
        .collect();
    let [value] = values[..] else {
        panic!("{key} must be set exactly once, found {values:?}")
    };
    value.to_owned()
}

/// The profile's rules, each on its own line in the file, without comments: allowed, then denied.
fn rules() -> (Vec<String>, Vec<String>) {
    let profile = text("apparmor/linuxhello-kpxc-bridge");
    let (_, body) = profile
        .split_once("flags=(attach_disconnected) {")
        .expect("a profile");
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && *line != "}")
        .map(|line| line.trim_end_matches(',').to_owned())
        .partition(|rule| !rule.starts_with("deny "))
}

#[test]
fn only_the_agent_can_connect_and_the_person_cannot_replace_the_socket() {
    for (key, value) in [
        // systemd makes the directory as root, with the mode below: nobody else can change it.
        ("ListenStream", "/run/linuxhello-kpxc/%i.sock"),
        ("DirectoryMode", "0755"),
        ("SocketUser", "root"),
        ("SocketGroup", "linuxhello"),
        ("SocketMode", "0660"),
        ("Accept", "no"),
    ] {
        assert_eq!(only("socket", key), value, "{key}");
    }
    assert!(!text("systemd/linuxhello-kpxc-bridge@.socket").contains("[Install]"));
}

#[test]
fn the_bridge_unit_runs_as_the_person_confined_and_without_privileges() {
    for (key, value) in [
        ("User", "%i"),
        ("StandardInput", "socket"),
        (
            "ExecStart",
            "/usr/libexec/linuxhello/linuxhello-kpxc-bridge",
        ),
        ("AppArmorProfile", "linuxhello-kpxc-bridge"),
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""),
        ("PrivateNetwork", "yes"),
        ("IPAddressDeny", "any"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("LimitCORE", "0"),
        ("MemorySwapMax", "0"),
        ("ProtectSystem", "strict"),
        ("ReadWritePaths", "-/home"),
        ("RestrictNamespaces", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("SystemCallArchitectures", "native"),
        ("DevicePolicy", "closed"),
        ("StartLimitIntervalSec", "0"),
    ] {
        assert_eq!(only("service", key), value, "{key}");
    }
    let check = only("service", "ExecStartPre");
    assert!(check.starts_with('+'), "the check needs full privileges");
    assert!(
        check.contains("\"linuxhello-kpxc-bridge (enforce)\""),
        "the check must demand enforce mode: {check}"
    );
    // RemoveIPC= would delete the person's own IPC objects each time the bridge ends.
    let unit = text("systemd/linuxhello-kpxc-bridge@.service");
    assert!(!unit.lines().any(|line| line.starts_with("RemoveIPC=")));
}

/// P-85: see `docs/security/properties.md`.
#[test]
fn the_bridge_opens_no_other_file_of_the_person() {
    let (allowed, denied) = rules();
    let files: Vec<&String> = allowed
        .iter()
        .filter(|rule| rule.contains('/') && !rule.starts_with("include"))
        .collect();
    assert_eq!(
        files,
        [
            "/usr/libexec/linuxhello/linuxhello-kpxc-bridge mr",
            "@{PROC}/@{pid}/attr/{,apparmor/}current r",
            "owner @{HOMEDIRS}/*/.local/share/linuxhello/ rw",
            "owner @{HOMEDIRS}/*/.local/share/linuxhello/passkeys.kdbx rw",
            "owner @{HOMEDIRS}/*/.local/share/linuxhello/.tmp* rw",
        ]
    );
    let others: Vec<&String> = allowed.iter().filter(|r| !files.contains(r)).collect();
    assert_eq!(
        others,
        ["include <abstractions/base>", "network unix stream"]
    );
    for rule in [
        "deny ptrace",
        "deny capability",
        "deny dbus",
        "deny network inet",
        "deny network inet6",
        "deny @{PROC}/*/mem rw",
        "deny /dev/tpm* rwklx",
        "deny /var/lib/linuxhello/** rwklx",
        "deny /run/linuxhello/** rwklx",
        "deny /run/linuxhello-tpm/** rwklx",
        "deny unix (connect, send) peer=(addr=@**)",
        "deny unix (listen) addr=@**",
    ] {
        assert!(denied.iter().any(|r| r == rule), "{rule} is missing");
    }
}

/// ADR-0035, decision 4: only the bridge opens the passkey file, so the Agent has no code for it.
#[test]
fn the_agent_links_no_code_that_opens_the_passkey_file() {
    let tree = Command::new(env!("CARGO"))
        .args(["tree", "--package", "linuxhello-agent", "--offline"])
        .args(["--edges", "normal,build", "--prefix", "none"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo tree");
    assert!(tree.status.success(), "{tree:?}");
    let tree = String::from_utf8(tree.stdout).unwrap();
    assert!(tree.contains("linuxhello-kpxc-bridge "), "{tree}");
    assert!(!tree.contains("keepass"), "{tree}");
}

#[test]
fn the_bridge_profile_parses() {
    let profile = file("apparmor/linuxhello-kpxc-bridge");
    let Ok(out) = Command::new("apparmor_parser")
        .args(["-Q", "-K", profile.to_str().expect("a path")])
        .output()
    else {
        eprintln!("SKIPPED: apparmor_parser is not installed, so the profile was not parsed");
        return;
    };
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
}

/// Runs `cases` in `node`, after a `load(file)` that returns a rule file as a function of an action and
/// a subject, with the name of the strict and of the Ubuntu 24.04 rule and the usual subjects.
fn with_the_rules(cases: &str) {
    let script = format!(
        r#"
        const load = (path) => {{
          let rule;
          const polkit = {{ Result: {{ YES: "yes" }}, addRule: (f) => {{ rule = f; }} }};
          eval(require("fs").readFileSync(path, "utf8"));
          return (action, subject) => rule(action, subject) ?? "none";
        }};
        const strict = load({strict:?}), wide = load({wide:?});
        const agent = {{ user: "linuxhello", system_unit: "linuxhello-agent.service", no_new_privileges: true }};
        // What polkit 124 says: the unit is null, no_new_privileges is missing (#666).
        const on2404 = {{ user: "linuxhello", system_unit: null }};
        const act = (unit, verb, id = "org.freedesktop.systemd1.manage-units") =>
          ({{ id: id, lookup: (key) => ({{ unit: unit, verb: verb }})[key] }});
        const good = "linuxhello-kpxc-bridge@1000.socket";
        const units = [good, "linuxhello-kpxc-bridge@60001.socket",
          "linuxhello-kpxc-bridge@999.socket", "linuxhello-kpxc-bridge@0.socket",
          "linuxhello-kpxc-bridge@01000.socket", "linuxhello-kpxc-bridge@x.socket",
          "linuxhello-kpxc-bridge@.socket", "linuxhello-kpxc-bridge@1000.socket\n",
          "xlinuxhello-kpxc-bridge@1000.socket", "linuxhello-kpxc-bridge@1000.service",
          "linuxhello-prompt@1000.service", "linuxhello-face.socket", "ssh.service", undefined];
        const verbs = ["start", "stop", "restart", "enable", "kill", undefined];
        const same = (what, got, want) => {{
          if (got !== want) {{ console.log(what + ": " + got + ", not " + want); process.exitCode = 1; }}
        }};
        {cases}
        "#,
        strict = file("polkit/52-linuxhello-kpxc-bridge.rules"),
        wide = file("polkit/ubuntu-24.04/52-linuxhello-kpxc-bridge.rules"),
    );
    let Ok(out) = Command::new("node").args(["-e", &script]).output() else {
        eprintln!("SKIPPED: node is not installed, so the rules were not run");
        return;
    };
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_bridge_rule_lets_only_the_agents_service_start_and_stop_only_bridge_sockets() {
    with_the_rules(
        r#"
        for (const unit of units) for (const verb of verbs) {
          const want = units.indexOf(unit) < 2 && (verb === "start" || verb === "stop") ? "yes" : "none";
          same(verb + " " + unit, strict(act(unit, verb), agent), want);
        }
        for (const subject of [{ ...agent, user: "anna" }, { user: "linuxhello" }, on2404,
                               { ...agent, system_unit: "linuxhello-ctap.service" },
                               { ...agent, no_new_privileges: false }]) {
          same(JSON.stringify(subject), strict(act(good, "start"), subject), "none");
        }
        for (const id of ["org.freedesktop.systemd1.manage-unit-files", "org.freedesktop.login1.reboot"]) {
          same(id, strict(act(good, "start", id), agent), "none");
        }
        "#,
    );
}

/// Decision #666, as `the_rules_for_ubuntu_24_04_allow_what_the_strict_rules_allow_to_the_account_alone`
/// in `prompt_unit.rs` states it for the other rules.
#[test]
fn the_bridge_rules_for_ubuntu_24_04_allow_what_the_strict_rule_allows_to_the_account_alone() {
    with_the_rules(
        r#"
        const newer = { ...on2404, no_new_privileges: true };
        for (const unit of units) for (const verb of verbs) {
          const what = verb + " " + unit;
          same(what, wide(act(unit, verb), on2404), strict(act(unit, verb), agent));
          for (const subject of [{ ...on2404, user: "anna" }, { ...on2404, user: "root" },
                                 { ...on2404, user: "linuxhello-ctap" },
                                 { ...on2404, system_unit: "linuxhello-ctap.service" }, newer,
                                 { ...newer, no_new_privileges: false }]) {
            same(what + " " + JSON.stringify(subject), wide(act(unit, verb), subject), "none");
          }
        }
        same("the control", wide(act(good, "start"), on2404), "yes");
        "#,
    );
}
