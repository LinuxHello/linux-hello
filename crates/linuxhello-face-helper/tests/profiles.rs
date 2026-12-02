//! The confinement files of the face helper in `security/`: its socket, its unit and its AppArmor
//! profile. The property tests read the files and check what they grant and refuse; the last tests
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

/// The `[Service]` settings of the helper's unit.
fn service() -> HashMap<String, Vec<String>> {
    settings_of("systemd/linuxhello-face@.service", "Service")
}

/// The non-comment lines of the helper's AppArmor profile, trimmed.
fn profile_rules() -> Vec<String> {
    read("apparmor/linuxhello-face-helper")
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
fn only_root_and_the_agents_group_may_ask_for_a_face_check() {
    let s = settings_of("systemd/linuxhello-face.socket", "Socket");
    assert_eq!(only(&s, "ListenStream"), "/run/linuxhello-face/face.sock");
    assert_eq!(only(&s, "SocketUser"), "root");
    assert_eq!(only(&s, "SocketGroup"), "linuxhello");
    assert_eq!(only(&s, "SocketMode"), "0660");
    assert_eq!(only(&s, "Accept"), "yes");
    assert_eq!(only(&s, "MaxConnections"), "4");
}

#[test]
fn the_connection_is_the_helpers_standard_input_and_output() {
    let s = service();
    assert_eq!(only(&s, "StandardInput"), "socket");
    assert_eq!(only(&s, "StandardOutput"), "socket");
    assert_eq!(only(&s, "ExecStart"), HELPER);
}

#[test]
fn the_face_unit_refuses_to_start_unless_apparmor_enforces_its_profile() {
    let s = service();
    assert_eq!(only(&s, "AppArmorProfile"), "linuxhello-face-helper");
    let check = only(&s, "ExecStartPre");
    assert!(check.starts_with("+/bin/sh -c "), "{check}");
    assert!(
        check.contains(
            "grep -qx \"linuxhello-face-helper (enforce)\" /sys/kernel/security/apparmor/profiles"
        ),
        "{check}"
    );
}

#[test]
fn the_face_unit_has_the_camera_and_no_capability_network_or_other_device() {
    let s = service();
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

#[test]
fn the_face_unit_cannot_reach_the_agents_state_sockets_or_the_bus() {
    let hidden = only(&service(), "InaccessiblePaths");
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
            "{path} is reachable: {hidden}"
        );
    }
}

#[test]
fn a_face_check_that_hangs_is_stopped() {
    assert_eq!(only(&service(), "RuntimeMaxSec"), "90");
}

#[test]
fn the_helper_profile_runs_python_for_howdy_and_no_other_program() {
    let rules = profile_rules();
    let executes: Vec<&String> = rules
        .iter()
        .filter(|r| {
            [" ix", " Cx", " Px", " Ux", " px", " cx", " ux"]
                .iter()
                .any(|m| r.contains(m))
        })
        .collect();
    assert_eq!(executes, ["/usr/bin/python3{,.[0-9]*} ix,"]);
    let devices: Vec<&String> = rules.iter().filter(|r| r.starts_with("/dev/")).collect();
    assert_eq!(devices, ["/dev/video[0-9]* rw,"]);
}

#[test]
fn the_helper_profile_denies_the_agents_state_the_bus_the_network_and_capabilities() {
    let rules = profile_rules();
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
        assert!(rules.contains(&rule.to_string()), "missing: {rule}");
    }
    assert!(!rules.iter().any(|r| r.starts_with("capability")));
    assert!(!rules.iter().any(|r| r.starts_with("dbus ")));
}

#[test]
fn the_helper_profile_parses() {
    let profile = Path::new(SECURITY).join("apparmor/linuxhello-face-helper");
    let Some((ok, output)) = run_tool(
        "apparmor_parser",
        &["-Q", "-K", profile.to_str().expect("a path")],
    ) else {
        return;
    };
    assert!(ok, "apparmor_parser refused the profile: {output}");
}

/// Where the face unit starts the helper.
const HELPER: &str = "/usr/libexec/linuxhello/linuxhello-face-helper";

/// Whether `path` is an executable file on this machine.
fn installed(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[test]
fn the_face_units_pass_systemd_analyze_verify() {
    let dir = Path::new(SECURITY).join("systemd");
    // An instance of the template, as the socket starts it; run from the directory, so that
    // systemd-analyze finds the template next to it.
    let output = match Command::new("systemd-analyze")
        .args([
            "verify",
            "--man=no",
            "linuxhello-face.socket",
            "linuxhello-face@0-1-2.service",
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
    // Where the helper is not installed, the instance's missing binary is the one message that must
    // be there, and it shows that the instance was loaded. Where it is installed (the prototype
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
