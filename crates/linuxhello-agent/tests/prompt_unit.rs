//! The files that start the Prompt UI (ADR-0034, point 2): the template unit
//! `linuxhello-prompt@.service` and the polkit rule that lets only the Agent start and stop it.
//! The property tests read the files; the rule is also run by `node` against a stand-in for
//! polkit, and that test is skipped, saying so, where `node` is not installed.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

/// The directory `security/` of the repository.
const SECURITY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../security");

/// Reads the unit and returns every value of each key in the named section.
fn settings_of(section: &str) -> HashMap<String, Vec<String>> {
    let path = Path::new(SECURITY).join("systemd/linuxhello-prompt@.service");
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
    let rule = Path::new(SECURITY).join("polkit/51-linuxhello-prompt.rules");
    let script = format!(
        r#"
        let rule;
        const polkit = {{ Result: {{ YES: "yes" }}, addRule: (f) => {{ rule = f; }} }};
        eval(require("fs").readFileSync({path:?}, "utf8"));
        const agent = {{ user: "linuxhello", system_unit: "linuxhello-agent.service", no_new_privileges: true }};
        const manage = (unit, verb) => ({{
          id: "org.freedesktop.systemd1.manage-units",
          lookup: (key) => ({{ unit: unit, verb: verb }})[key],
        }});
        const prompt = "linuxhello-prompt@1000.service";
        const cases = [];
        for (const verb of ["start", "stop"]) {{
          cases.push([manage(prompt, verb), agent, "yes"]);
          cases.push([manage("linuxhello-prompt@60001.service", verb), agent, "yes"]);
        }}
        for (const unit of ["linuxhello-prompt@999.service", "linuxhello-prompt@0.service",
                            "linuxhello-prompt@01000.service", "linuxhello-prompt@.service",
                            "linuxhello-prompt@x.service", "linuxhello-prompt@1000.service.d",
                            "linuxhello-prompt@1000.service\n", "xlinuxhello-prompt@1000.service",
                            "linuxhello-face@1000.service", "ssh.service", undefined]) {{
          cases.push([manage(unit, "start"), agent, "none"]);
        }}
        for (const verb of ["restart", "reload", "enable", "kill", undefined]) {{
          cases.push([manage(prompt, verb), agent, "none"]);
        }}
        for (const subject of [{{ ...agent, user: "anna" }},
                               {{ ...agent, system_unit: "linuxhello-ctap.service" }},
                               {{ user: "linuxhello" }},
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
        ("ExecStart", "/usr/libexec/linuxhello/linuxhello-prompt"),
        ("AppArmorProfile", "linuxhello-prompt"),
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
        check.contains("\"linuxhello-prompt (enforce)\""),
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
        ["XDG_RUNTIME_DIR=/run/user/%i", "QT_QPA_PLATFORM=wayland"]
    );
    let unit = settings_of("Unit");
    for key in ["Requisite", "PartOf", "After"] {
        assert_eq!(only(&unit, key), "user-runtime-dir@%i.service", "{key}");
    }
    // BindsTo= would create a runtime directory for a user who has no session (spike 0616).
    assert!(!unit.contains_key("BindsTo"), "BindsTo must not be set");
}
