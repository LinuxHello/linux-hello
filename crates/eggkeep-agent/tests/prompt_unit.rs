//! The files that start and confine the Prompt UI (ADR-0034, points 1 and 2): the template unit
//! `eggkeep-prompt@.service`, the polkit rule that lets only the Agent start and stop it, and the
//! AppArmor profile `eggkeep-prompt`. The property tests read the files. The rule is also run by
//! `node` against a stand-in for polkit, and the profile is read by the real parser; each of the two
//! is skipped, saying so, where its program is not installed.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

/// The directory `security/` of the repository.
const SECURITY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../security");

/// Reads the unit and returns every value of each key in the named section.
fn settings_of(section: &str) -> HashMap<String, Vec<String>> {
    let path = Path::new(SECURITY).join("systemd/eggkeep-prompt@.service");
    let unit = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut settings: HashMap<String, Vec<String>> = HashMap::new();
    let mut in_section = false;
    for line in unit.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line == format!("[{section}]");
        } else if in_section && !line.starts_with('#') {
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

#[test]
fn the_prompt_rule_lets_only_the_agents_service_start_and_stop_only_prompt_units() {
    let rule = Path::new(SECURITY).join("polkit/51-eggkeep-prompt.rules");
    let script = format!(
        r#"
        let rule;
        const polkit = {{ Result: {{ YES: "yes" }}, addRule: (f) => {{ rule = f; }} }};
        eval(require("fs").readFileSync({path:?}, "utf8"));
        const agent = {{ user: "eggkeep", system_unit: "eggkeep-agent.service", no_new_privileges: true }};
        const manage = (unit, verb) => ({{
          id: "org.freedesktop.systemd1.manage-units",
          lookup: (key) => ({{ unit: unit, verb: verb }})[key],
        }});
        const prompt = "eggkeep-prompt@1000.service";
        const cases = [];
        for (const verb of ["start", "stop"]) {{
          cases.push([manage(prompt, verb), agent, "yes"]);
          cases.push([manage("eggkeep-prompt@60001.service", verb), agent, "yes"]);
        }}
        for (const unit of ["eggkeep-prompt@999.service", "eggkeep-prompt@0.service",
                            "eggkeep-prompt@01000.service", "eggkeep-prompt@.service",
                            "eggkeep-prompt@x.service", "eggkeep-prompt@1000.service.d",
                            "eggkeep-prompt@1000.service\n", "xeggkeep-prompt@1000.service",
                            "eggkeep-face@1000.service", "ssh.service", undefined]) {{
          cases.push([manage(unit, "start"), agent, "none"]);
        }}
        for (const verb of ["restart", "reload", "enable", "kill", undefined]) {{
          cases.push([manage(prompt, verb), agent, "none"]);
        }}
        for (const subject of [{{ ...agent, user: "anna" }},
                               {{ ...agent, system_unit: "eggkeep-ctap.service" }},
                               {{ user: "eggkeep" }},
                               {{ ...agent, no_new_privileges: false }}]) {{
          cases.push([manage(prompt, "start"), subject, "none"]);
        }}
        for (const id of ["org.freedesktop.systemd1.manage-unit-files",
                          "org.freedesktop.login1.reboot"]) {{
          cases.push([{{ ...manage(prompt, "start"), id: id }}, agent, "none"]);
        }}
        for (const [action, subject, want] of cases) {{
          const got = rule(action, subject) ?? "none";
          if (got !== want) {{
            console.log(action.id + " " + action.lookup("unit") + " " + action.lookup("verb") +
                        " " + JSON.stringify(subject) + ": " + got + ", not " + want);
            process.exitCode = 1;
          }}
        }}
        "#,
        path = rule.to_str().expect("a path")
    );
    assert!(rule.is_file(), "{} is missing", rule.display());
    let Ok(out) = Command::new("node").args(["-e", &script]).output() else {
        eprintln!("SKIPPED: node is not installed, so the rule was not run");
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
fn the_prompt_unit_runs_as_its_user_confined_and_without_privileges() {
    let s = settings_of("Service");
    for (key, value) in [
        ("User", "%i"),
        ("ExecStart", "/usr/libexec/eggkeep/eggkeep-prompt"),
        ("AppArmorProfile", "eggkeep-prompt"),
        ("NoNewPrivileges", "yes"),
        ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""),
        ("PrivateNetwork", "yes"),
        ("IPAddressDeny", "any"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("LimitCORE", "0"),
        ("ProtectSystem", "strict"),
        ("RestrictNamespaces", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("LockPersonality", "yes"),
        ("SystemCallArchitectures", "native"),
        ("DevicePolicy", "closed"),
    ] {
        assert_eq!(only(&s, key), value, "{key}");
    }
    let check = only(&s, "ExecStartPre");
    assert!(check.starts_with('+'), "the check needs full privileges");
    assert!(
        check.contains("\"eggkeep-prompt (enforce)\""),
        "the check must demand enforce mode: {check}"
    );
    // The window has to reach the compositor's socket under /run/user, and the unit runs as the
    // person it asks: RemoveIPC= would delete that person's IPC objects when the window closes.
    for key in ["ProtectHome", "RemoveIPC", "DeviceAllow"] {
        assert!(!s.contains_key(key), "{key} must not be set");
    }
    assert_eq!(
        only(&settings_of("Unit"), "CollectMode"),
        "inactive-or-failed"
    );
}

#[test]
fn the_prompt_unit_reaches_the_wayland_session_and_ends_with_it() {
    let service = settings_of("Service");
    let environment = service.get("Environment").cloned().unwrap_or_default();
    assert_eq!(
        environment,
        [
            "XDG_RUNTIME_DIR=/run/user/%i",
            "QT_QPA_PLATFORM=wayland",
            "QT_QUICK_BACKEND=software"
        ]
    );
    let unit = settings_of("Unit");
    for key in ["Requisite", "PartOf", "After"] {
        assert_eq!(only(&unit, key), "user-runtime-dir@%i.service", "{key}");
    }
    // BindsTo= would create a runtime directory for a user who has no session (spike 0616).
    assert!(!unit.contains_key("BindsTo"), "BindsTo must not be set");
}

/// The rules of the prompt's profile, without comments, each on one line; `deny` rules apart.
fn profile_rules() -> (Vec<String>, Vec<String>) {
    let path = Path::new(SECURITY).join("apparmor/eggkeep-prompt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .collect();
    let text = text.join(" ");
    let body = text
        .split_once("flags=(attach_disconnected) {")
        .expect("a profile")
        .1;
    let body = body
        .strip_suffix('}')
        .expect("one profile, and nothing after it");
    // A comma ends a rule only where a space follows; the ones inside braces have none.
    body.replace('>', ">, ")
        .replace("(connect, send)", "(connect,send)")
        .split(", ")
        .map(|rule| rule.trim().trim_end_matches(',').to_string())
        .filter(|rule| !rule.is_empty())
        .partition(|rule| !rule.starts_with("deny "))
}

#[test]
fn the_prompt_profile_parses() {
    let profile = Path::new(SECURITY).join("apparmor/eggkeep-prompt");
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

#[test]
fn the_prompt_profile_calls_only_the_windows_ten_members_of_the_agent() {
    let (allowed, _) = profile_rules();
    let bus: Vec<&String> = allowed.iter().filter(|r| r.starts_with("dbus")).collect();
    assert_eq!(
        bus,
        [
            "dbus send bus=system path=/org/freedesktop/DBus interface=org.freedesktop.DBus \
             member=Hello peer=(name=org.freedesktop.DBus)",
            "dbus send bus=system path=/io/github/Eggkeep/Agent1 \
             interface=io.github.Eggkeep.Agent1 \
             member={GetPasskeyRequest,GetPasskeyAccounts,ChoosePasskeyAccount,GetPasskeyNotices,GetPasskeyMethods,RefusePasskeyRequest,ExpectPasskeyPin,GetPinRequest,ExpectRequestedPin,RefusePinRequest} \
             peer=(name=io.github.Eggkeep.Agent1 label=\"eggkeep-agent{,//&unconfined}\")",
        ]
    );
}

#[test]
fn the_prompt_profile_grants_no_network_no_capability_and_no_tracing() {
    let (allowed, denied) = profile_rules();
    for word in [
        "capability",
        "ptrace",
        "mount",
        "signal",
        "userns",
        "change_profile",
    ] {
        assert!(!allowed.iter().any(|r| r.starts_with(word)), "{word}");
    }
    let network: Vec<&String> = allowed
        .iter()
        .filter(|r| r.starts_with("network"))
        .collect();
    assert_eq!(network, ["network unix stream"]);
    for rule in [
        "deny ptrace",
        "deny capability",
        "deny network inet",
        "deny network inet6",
        "deny @{PROC}/*/mem rw",
        "deny /home/** rwklx",
        "deny /root/** rwklx",
        "deny /dev/tpm* rwklx",
        "deny /var/lib/eggkeep/** rwklx",
        "deny /run/eggkeep-tpm/** rwklx",
        "deny unix (connect,send) peer=(addr=@**)",
        "deny unix (listen) addr=@**",
    ] {
        assert!(denied.iter().any(|r| r == rule), "{rule} is missing");
    }
}

#[test]
fn the_prompt_profile_reaches_only_the_compositor_the_bus_and_the_pin_socket() {
    let (allowed, denied) = profile_rules();
    let written: Vec<&String> = allowed
        .iter()
        .filter(|r| r.rsplit(' ').next().is_some_and(|mode| mode.contains('w')))
        .collect();
    assert_eq!(
        written,
        [
            "owner @{run}/user/@{uid}/wayland-[0-9]* rw",
            "/run/dbus/system_bus_socket rw",
            "/run/eggkeep/pin.sock rw",
        ]
    );
    // Of the settings in /etc it reads only what Qt needs to draw the mouse pointer.
    let settings: Vec<&String> = allowed.iter().filter(|r| r.starts_with("/etc/")).collect();
    assert_eq!(settings, ["/etc/X11/cursors/*.theme r"]);
    // Of the person's own files it reads one, with the desktop's colours, and never writes it.
    let own: Vec<&String> = allowed
        .iter()
        .filter(|r| r.contains("/user/") && !r.contains("wayland"))
        .collect();
    assert_eq!(own, ["owner @{run}/user/@{uid}/eggkeep-colours r"]);
    // Any program of the person answers on the session bus.
    assert!(denied.contains(&"deny @{run}/user/*/bus rw".to_string()));
    let includes: Vec<&String> = allowed.iter().filter(|r| r.contains("include")).collect();
    assert_eq!(
        includes,
        [
            "include <abstractions/base>",
            "include <abstractions/fonts>"
        ]
    );
}

#[test]
fn the_prompt_window_is_painted_without_opengl() {
    // Loading Mesa's OpenGL took more than half of the time until the window showed (#693).
    let environment = settings_of("Service")
        .get("Environment")
        .cloned()
        .unwrap_or_default();
    let painters: Vec<&String> = environment
        .iter()
        .filter(|value| value.starts_with("QT_QUICK_BACKEND="))
        .collect();
    assert_eq!(painters, ["QT_QUICK_BACKEND=software"]);
    let (allowed, denied) = profile_rules();
    for part in ["glvnd", "drirc", "/dri", "vulkan", "cpu_capacity"] {
        let rules: Vec<&String> = allowed.iter().filter(|r| r.contains(part)).collect();
        assert!(rules.is_empty(), "{rules:?}");
    }
    for rule in [
        "deny /dev/dri/{,**} rwklx",
        "deny /{etc,usr/share}/vulkan/{,**} r",
        "deny /{etc,usr/share}/glvnd/{,**} r",
    ] {
        assert!(denied.contains(&rule.to_string()), "{rule}");
    }
}

#[test]
fn the_prompt_profile_starts_no_program() {
    let (allowed, _) = profile_rules();
    for rule in allowed.iter().filter(|r| {
        !["include", "dbus", "network"]
            .iter()
            .any(|kind| r.starts_with(kind))
    }) {
        let mode = rule.rsplit(' ').next().expect("a mode");
        assert!(mode.chars().all(|c| "rwmk".contains(c)), "{rule}");
    }
}

/// Decision #666 (ADR-0034, second amendment of 2026-12-22): polkit 124 of Ubuntu 24.04 names no
/// system unit, so the rules for that release recognise the Agent by its account alone. They allow
/// what the strict rules allow to the Agent's service and nothing more, and no other account. Where
/// polkit does say something about the unit, only the Agent's own is accepted.
#[test]
fn the_rules_for_ubuntu_24_04_allow_what_the_strict_rules_allow_to_the_account_alone() {
    let polkit = Path::new(SECURITY).join("polkit");
    let script = format!(
        r#"
        const load = (name) => {{
          const rules = [];
          const polkit = {{ Result: {{ YES: "yes", NO: "no" }}, addRule: (f) => {{ rules.push(f); }} }};
          eval(require("fs").readFileSync({dir:?} + "/" + name, "utf8"));
          // The first rule with an answer decides, as in polkit.
          return (action, subject) => rules.map((r) => r(action, subject)).find((a) => a) ?? "none";
        }};
        const agent = {{ user: "eggkeep", system_unit: "eggkeep-agent.service", no_new_privileges: true }};
        // What polkit 124 says, seen in the test VM: the unit is null, no_new_privileges is missing.
        const on2404 = {{ user: "eggkeep", system_unit: null }};
        const newer = {{ user: "eggkeep", system_unit: null, no_new_privileges: true }};
        const actions = [];
        for (const id of ["net.reactivated.fprint.device.verify",
                          "net.reactivated.fprint.device.setusername",
                          "net.reactivated.fprint.device.enroll",
                          "net.reactivated.fprint.device.other",
                          "org.freedesktop.login1.reboot",
                          "org.freedesktop.systemd1.manage-unit-files",
                          "org.freedesktop.systemd1.manage-units"]) {{
          for (const verb of ["start", "stop", "restart", "enable", "kill", undefined]) {{
            for (const unit of ["eggkeep-prompt@1000.service", "eggkeep-prompt@60001.service",
                                "eggkeep-prompt@999.service", "eggkeep-prompt@0.service",
                                "eggkeep-prompt@01000.service", "eggkeep-prompt@x.service",
                                "eggkeep-prompt@1000.service\n", "xeggkeep-prompt@1000.service",
                                "eggkeep-face@1000.service", "ssh.service", undefined]) {{
              actions.push({{ id: id, lookup: (key) => ({{ unit: unit, verb: verb }})[key] }});
            }}
          }}
        }}
        const fail = (what) => {{ console.log(what); process.exitCode = 1; }};
        for (const name of ["50-eggkeep-agent.rules", "51-eggkeep-prompt.rules"]) {{
          const strict = load(name);
          const wide = load("ubuntu-24.04/" + name);
          let allowed = 0;
          for (const action of actions) {{
            const what = name + " " + action.id + " " + action.lookup("verb") + " " + action.lookup("unit");
            const want = strict(action, agent);
            if (want === "yes") allowed += 1;
            if (wide(action, on2404) !== want) fail(what + ": not what the strict rule says");
            for (const subject of [{{ ...on2404, user: "anna" }}, {{ ...on2404, user: "eggkeep-ctap" }},
                                   {{ ...on2404, user: "root" }},
                                   {{ ...on2404, system_unit: "eggkeep-ctap.service" }},
                                   newer, {{ ...newer, no_new_privileges: false }},
                                   {{ ...newer, system_unit: "eggkeep-ctap.service" }}]) {{
              const refused = name.startsWith("50-") && action.id.endsWith("device.enroll") ? "no" : "none";
              if (wide(action, subject) !== refused) fail(what + ": allowed to " + JSON.stringify(subject));
            }}
          }}
          if (allowed === 0) fail(name + ": the strict rule allowed nothing, so nothing was compared");
        }}
        "#,
        dir = polkit.to_str().expect("a path")
    );
    for name in ["50-eggkeep-agent.rules", "51-eggkeep-prompt.rules"] {
        let rule = polkit.join("ubuntu-24.04").join(name);
        assert!(rule.is_file(), "{} is missing", rule.display());
    }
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

/// Only the account `eggkeep` is recognised on Ubuntu 24.04, so no other unit may run under it.
#[test]
fn only_the_agents_unit_runs_under_the_agents_account() {
    let dir = Path::new(SECURITY).join("systemd");
    let mut units = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("security/systemd") {
        let path = entry.expect("an entry").path();
        let text = std::fs::read_to_string(&path).expect("a unit");
        if text.lines().any(|l| l.trim() == "User=eggkeep") {
            units.push(path.file_name().expect("a name").to_owned());
        }
    }
    assert_eq!(units, ["eggkeep-agent.service"]);
}
