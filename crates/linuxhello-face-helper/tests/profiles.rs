//! The confinement files of the face helper in `security/`: for each of its two roles, a socket, a
//! unit and an AppArmor profile. The property tests read the files and check what they grant and refuse; the last tests
//! also run the real parsers (`systemd-analyze verify`, `apparmor_parser -Q`) when they are
//! installed and say so when they are not. What the files do on a real system is checked by the
//! `confinement` job (`scripts/ci/confinement.sh`).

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

/// Every value of each key in the named section of a file under `security/`.
fn settings_of(file: &str, section: &str) -> HashMap<String, Vec<String>> {
    let mut settings: HashMap<String, Vec<String>> = HashMap::new();
    let mut in_section = false;
    for line in read(file).lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line == format!("[{section}]");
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

/// One role of the helper and its three files.
struct Unit {
    /// The socket file under `security/systemd/`.
    socket: &'static str,
    /// The service template under `security/systemd/`.
    service: &'static str,
    /// The path the socket listens on.
    listen: &'static str,
    /// How many requests may run at once.
    connections: &'static str,
    /// The helper's command line in the unit.
    exec: &'static str,
    /// The AppArmor profile's name, which is also its file under `security/apparmor/`.
    profile: &'static str,
}

/// The face check: sign-in, the settings page's test, and whether a model exists.
const CHECK: Unit = Unit {
    socket: "systemd/linuxhello-face.socket",
    service: "systemd/linuxhello-face@.service",
    listen: "/run/linuxhello-face/face.sock",
    connections: "4",
    exec: HELPER,
    profile: "linuxhello-face-helper",
};

/// The recording and deleting of face models.
const ENROL: Unit = Unit {
    socket: "systemd/linuxhello-face-enrol.socket",
    service: "systemd/linuxhello-face-enrol@.service",
    listen: "/run/linuxhello-face/enrol.sock",
    connections: "1",
    exec: "/usr/libexec/linuxhello/linuxhello-face-helper enrol",
    profile: "linuxhello-face-enrol",
};

/// Where the face units start the helper.
const HELPER: &str = "/usr/libexec/linuxhello/linuxhello-face-helper";

/// Where Howdy 2 keeps the face models, as the units name it.
const MODELS: &str = "/usr/lib/security/howdy/models";

/// Where Howdy 3 keeps them.
const MODELS_HOWDY_3: &str = "/etc/howdy/models";

/// The `[Service]` settings of a unit.
fn service(unit: &Unit) -> HashMap<String, Vec<String>> {
    settings_of(unit.service, "Service")
}

/// The non-comment lines of a unit's AppArmor profile, trimmed.
fn profile_rules(unit: &Unit) -> Vec<String> {
    read(&format!("apparmor/{}", unit.profile))
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Runs a tool, or says it is not installed and returns none.
fn run_tool(tool: &str, arguments: &[&str]) -> Option<(bool, String)> {
    match Command::new(tool).args(arguments).output() {
        Ok(out) => Some((
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )),
        Err(_) => {
            eprintln!("SKIPPED: {tool} is not installed, so the file was not parsed by it");
            None
        }
    }
}

#[test]
fn only_root_and_the_agents_group_may_ask_for_a_face_check_or_a_recording() {
    for unit in [CHECK, ENROL] {
        let s = settings_of(unit.socket, "Socket");
        assert_eq!(only(&s, "ListenStream"), unit.listen);
        assert_eq!(only(&s, "SocketUser"), "root");
        assert_eq!(only(&s, "SocketGroup"), "linuxhello");
        assert_eq!(only(&s, "SocketMode"), "0660");
        assert_eq!(only(&s, "Accept"), "yes");
        assert_eq!(only(&s, "MaxConnections"), unit.connections);
    }
}

#[test]
fn the_connection_is_the_helpers_standard_input_and_output() {
    for unit in [CHECK, ENROL] {
        let s = service(&unit);
        assert_eq!(only(&s, "StandardInput"), "socket");
        assert_eq!(only(&s, "StandardOutput"), "socket");
        assert_eq!(only(&s, "ExecStart"), unit.exec);
    }
}

#[test]
fn the_face_units_refuse_to_start_unless_apparmor_enforces_their_profile() {
    for unit in [CHECK, ENROL] {
        let s = service(&unit);
        assert_eq!(only(&s, "AppArmorProfile"), unit.profile);
        let checks: Vec<&String> = s["ExecStartPre"]
            .iter()
            .filter(|c| c.starts_with("+/bin/sh -c "))
            .collect();
        let wanted = format!(
            "grep -qx \"{} (enforce)\" /sys/kernel/security/apparmor/profiles",
            unit.profile
        );
        assert!(
            checks.len() == 1 && checks[0].contains(&wanted),
            "{}: {checks:?}",
            unit.service
        );
        // It is the first command, and not ignored when it fails.
        assert_eq!(&s["ExecStartPre"][0], checks[0]);
    }
}

#[test]
fn the_face_units_have_the_camera_and_no_capability_network_or_other_device() {
    for unit in [CHECK, ENROL] {
        let s = service(&unit);
        assert_eq!(only(&s, "CapabilityBoundingSet"), "");
        assert_eq!(only(&s, "AmbientCapabilities"), "");
        assert_eq!(only(&s, "NoNewPrivileges"), "yes");
        assert_eq!(only(&s, "DevicePolicy"), "closed");
        assert_eq!(only(&s, "DeviceAllow"), "char-video4linux rw");
        assert_eq!(only(&s, "PrivateNetwork"), "yes");
        assert_eq!(only(&s, "IPAddressDeny"), "any");
        assert_eq!(only(&s, "RestrictAddressFamilies"), "AF_UNIX");
        assert_eq!(only(&s, "ProtectSystem"), "strict");
        assert_eq!(only(&s, "ProtectHome"), "yes");
        assert_eq!(only(&s, "LimitCORE"), "0");
        assert_eq!(only(&s, "MemorySwapMax"), "0");
    }
}

#[test]
fn the_face_units_cannot_reach_the_agents_state_sockets_or_the_bus() {
    for unit in [CHECK, ENROL] {
        let hidden = only(&service(&unit), "InaccessiblePaths");
        for path in [
            "/var/lib/linuxhello",
            "/run/linuxhello",
            "/run/linuxhello-tpm",
            "/run/dbus",
            "/etc/linuxhello",
        ] {
            assert!(
                hidden
                    .split_whitespace()
                    .any(|p| p.trim_start_matches('-') == path),
                "{}: {path} is reachable: {hidden}",
                unit.service
            );
        }
    }
}

/// The account the face check runs as (ADR-0023, amendment of 2026-12-07).
const ACCOUNT: &str = "linuxhello-face";

/// What the face check's unit runs as root before each check, after the AppArmor check: make each
/// Howdy's model folder where that Howdy is installed, then give the folder and its `*.dat` models
/// to the account's group, readable and not writable by it. `find -P` never follows a link, and
/// `-type` keeps it to real folders and regular files; a failure is ignored, because one of the two
/// folders is always missing.
fn permission_fix() -> Vec<String> {
    let folders = format!("{MODELS} {MODELS_HOWDY_3}");
    vec![
        format!("-+/usr/bin/mkdir -m 0750 {MODELS}"),
        format!("-+/usr/bin/mkdir -m 0750 {MODELS_HOWDY_3}"),
        format!(
            "-+/usr/bin/find -P {folders} -maxdepth 0 -type d \
             -exec /usr/bin/chown root:{ACCOUNT} {{}} + -exec /usr/bin/chmod 0750 {{}} +"
        ),
        format!(
            "-+/usr/bin/find -P {folders} -mindepth 1 -maxdepth 1 -type f -name *.dat \
             -exec /usr/bin/chown root:{ACCOUNT} {{}} + -exec /usr/bin/chmod 0640 {{}} +"
        ),
    ]
}

#[test]
fn the_face_check_runs_as_its_own_account() {
    let check = service(&CHECK);
    assert_eq!(only(&check, "User"), ACCOUNT);
    assert_eq!(only(&check, "Group"), ACCOUNT);
    assert_eq!(only(&check, "SupplementaryGroups"), "video");
    // Recording writes root's model folder and stays root.
    assert_eq!(only(&service(&ENROL), "User"), "root");
    // A system account with a group of its own (an ID of "-" makes one of the same name), no
    // home and no shell, and in no other group.
    let sysusers = read("systemd/linuxhello.sysusers");
    let lines: Vec<Vec<&str>> = sysusers
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| l.split_whitespace().collect())
        .filter(|f: &Vec<&str>| f.get(1) == Some(&ACCOUNT))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let user = &lines[0];
    assert_eq!((user[0], user[2]), ("u", "-"), "{user:?}");
    assert_eq!(
        user[user.len() - 2..],
        ["-", "/usr/sbin/nologin"],
        "{user:?}"
    );
}

#[test]
fn the_face_models_are_readable_by_the_face_checks_group_and_written_by_root_only() {
    let check = service(&CHECK);
    // The AppArmor check, then the permission fix, and nothing else.
    assert_eq!(check["ExecStartPre"][1..], permission_fix()[..]);
    // The check itself still writes no folder.
    assert!(!check.contains_key("ReadWritePaths"), "{check:?}");
}

#[test]
fn the_model_permission_fix_does_not_follow_symlinks() {
    for command in permission_fix() {
        assert!(!command.contains(" -R "), "{command}");
        if command.contains("/usr/bin/find") {
            assert!(command.starts_with("-+/usr/bin/find -P "), "{command}");
            assert!(command.contains(" -type "), "{command}");
            for following in [" -L ", " -H ", " -follow "] {
                assert!(!command.contains(following), "{command}");
            }
        }
    }
}

#[test]
fn only_the_recording_unit_may_write_the_face_models() {
    let check = service(&CHECK);
    assert!(!check.contains_key("ReadWritePaths"), "{check:?}");
    // Before each check, root changes only the owner and mode of the models, never their
    // content; that is the permission fix and nothing more.
    assert_eq!(check["ExecStartPre"].len(), 1 + permission_fix().len());
    let enrol = service(&ENROL);
    assert_eq!(
        only(&enrol, "ReadWritePaths"),
        format!("-{MODELS} -{MODELS_HOWDY_3}")
    );
    // Each model folder is made outside the sandbox, without -p, so that it is made only where
    // that Howdy is installed; a failure is ignored.
    assert_eq!(
        enrol["ExecStartPre"][1..],
        [
            format!("-+/usr/bin/mkdir -m 0755 {MODELS}"),
            format!("-+/usr/bin/mkdir -m 0755 {MODELS_HOWDY_3}")
        ]
    );
}

#[test]
fn a_face_check_or_recording_that_hangs_is_stopped() {
    for unit in [CHECK, ENROL] {
        assert_eq!(only(&service(&unit), "RuntimeMaxSec"), "90");
    }
}

#[test]
fn the_helper_profiles_run_python_for_howdy_and_no_other_program() {
    for unit in [CHECK, ENROL] {
        let rules = profile_rules(&unit);
        let executes: Vec<&String> = rules
            .iter()
            .filter(|r| {
                [" ix", " Cx", " Px", " Ux", " px", " cx", " ux"]
                    .iter()
                    .any(|m| r.contains(m))
            })
            .collect();
        assert_eq!(
            executes,
            ["/usr/bin/python3{,.[0-9]*} ix,"],
            "{}",
            unit.profile
        );
        let devices: Vec<&String> = rules.iter().filter(|r| r.starts_with("/dev/")).collect();
        assert_eq!(devices, ["/dev/video[0-9]* rw,"], "{}", unit.profile);
    }
}

#[test]
fn the_helper_profiles_deny_the_agents_state_the_bus_the_network_and_capabilities() {
    for unit in [CHECK, ENROL] {
        let rules = profile_rules(&unit);
        for rule in [
            "deny /var/lib/linuxhello/** rwklx,",
            "deny /run/linuxhello/** rwklx,",
            "deny /run/linuxhello-tpm/** rwklx,",
            "deny /run/dbus/** rwklx,",
            "deny dbus,",
            "deny network inet,",
            "deny network inet6,",
            "deny capability,",
            "deny ptrace,",
            "deny /etc/shadow* rwklx,",
        ] {
            assert!(
                rules.contains(&rule.to_string()),
                "{}: missing {rule}",
                unit.profile
            );
        }
        assert!(!rules.iter().any(|r| r.starts_with("capability")));
        assert!(!rules.iter().any(|r| r.starts_with("dbus ")));
    }
}

#[test]
fn the_check_profile_writes_no_face_model() {
    let rules = profile_rules(&CHECK);
    assert!(rules.contains(&"deny /{usr/,}lib/security/howdy/models/** wl,".to_string()));
    assert!(rules.contains(&"deny /etc/howdy/models/** wl,".to_string()));
    assert!(!rules
        .iter()
        .any(|r| r.contains("howdy/models") && !r.starts_with("deny ")));
}

#[test]
fn howdy_reads_no_control_group_in_either_profile() {
    for unit in [CHECK, ENROL] {
        let rules = profile_rules(&unit);
        assert!(
            rules.contains(&"deny @{PROC}/@{pid}/cgroup r,".to_string()),
            "{}",
            unit.profile
        );
        assert!(!rules
            .iter()
            .any(|r| r.contains("cgroup") && !r.starts_with("deny ")));
    }
}

/// The recording profile may do what the check profile does, and write the models, and nothing
/// more: a rule added to one and forgotten in the other fails here.
#[test]
fn the_recording_profile_is_the_check_profile_plus_writing_the_models() {
    let check: Vec<String> = profile_rules(&CHECK)
        .into_iter()
        .filter(|r| !r.starts_with("profile ") && !r.contains("howdy/models"))
        .collect();
    let enrol: Vec<String> = profile_rules(&ENROL)
        .into_iter()
        .filter(|r| !r.starts_with("profile ") && !r.contains("howdy/models"))
        .collect();
    assert_eq!(check, enrol);
    let writes: Vec<String> = profile_rules(&ENROL)
        .into_iter()
        .filter(|r| r.contains("howdy/models"))
        .collect();
    assert_eq!(
        writes,
        [
            "/{usr/,}lib/security/howdy/models/ rw,",
            "/{usr/,}lib/security/howdy/models/*.dat rw,",
            "/etc/howdy/models/ rw,",
            "/etc/howdy/models/*.dat rw,"
        ]
    );
    // No attachment: only the unit puts the helper under it.
    assert!(profile_rules(&ENROL)
        .contains(&"profile linuxhello-face-enrol flags=(attach_disconnected) {".to_string()));
}

#[test]
fn the_helper_profiles_parse() {
    for unit in [CHECK, ENROL] {
        let profile = Path::new(SECURITY).join(format!("apparmor/{}", unit.profile));
        let Some((ok, output)) = run_tool(
            "apparmor_parser",
            &["-Q", "-K", profile.to_str().expect("a path")],
        ) else {
            return;
        };
        assert!(ok, "apparmor_parser refused {}: {output}", unit.profile);
    }
}

/// Whether `path` is an executable file on this machine.
fn installed(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[test]
fn the_face_units_pass_systemd_analyze_verify() {
    let dir = Path::new(SECURITY).join("systemd");
    // An instance of each template, as its socket starts it; run from the directory, so that
    // systemd-analyze finds the templates next to them.
    let output = match Command::new("systemd-analyze")
        .args([
            "verify",
            "--man=no",
            "linuxhello-face.socket",
            "linuxhello-face@0-1-2.service",
            "linuxhello-face-enrol.socket",
            "linuxhello-face-enrol@0-1-2.service",
        ])
        .current_dir(&dir)
        .output()
    {
        Ok(out) => format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(_) => {
            eprintln!("SKIPPED: systemd-analyze is not installed, so the units were not parsed");
            return;
        }
    };
    // Where the helper is not installed, the instances' missing binary is the one message that must
    // be there, and it shows that the instances were loaded. Where it is installed (the prototype
    // installer ran), a clean output is right. Every other message about these units is a defect.
    if !installed(HELPER) {
        assert!(
            output.contains("linuxhello-face-helper is not executable"),
            "the instance was not loaded: {output}"
        );
    }
    let defects: Vec<&str> = output
        .lines()
        .filter(|l| l.contains("linuxhello-face") && !l.contains("is not executable"))
        .collect();
    assert!(defects.is_empty(), "{defects:?}");
}
