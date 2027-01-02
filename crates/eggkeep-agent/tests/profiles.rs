//! The confinement files of the Agent: the systemd unit, its sysusers entry and its AppArmor
//! profile in `security/`. The property tests read the files and check what they grant and
//! refuse; the last test of each file also runs the real parser (`systemd-analyze verify`,
//! `apparmor_parser -Q`) when it is installed and says so when it is not.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use eggkeep_dbus::AGENT_BUS_NAME;

/// The directory `security/` of the repository.
const SECURITY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../security");

/// The text of a file under `security/`.
fn read(relative: &str) -> String {
    std::fs::read_to_string(Path::new(SECURITY).join(relative))
        .unwrap_or_else(|e| panic!("{relative}: {e}"))
}

/// Reads a file under `security/` and returns every value of each key in the named section.
fn settings_of(file: &str, section: &str) -> HashMap<String, Vec<String>> {
    let mut settings: HashMap<String, Vec<String>> = HashMap::new();
    let mut in_section = false;
    for line in read(file).lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line == format!("[{}]", section);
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

/// The `[Service]` settings of the unit: every value of each key, in order.
fn service_settings() -> HashMap<String, Vec<String>> {
    settings_of("systemd/eggkeep-agent.service", "Service")
}

/// The one value of a setting; fails if it is missing or set more than once.
fn only(settings: &HashMap<String, Vec<String>>, key: &str) -> String {
    match settings.get(key).map(Vec::as_slice) {
        Some([value]) => value.clone(),
        other => panic!("{key} must be set exactly once, found {other:?}"),
    }
}

/// The non-comment lines of the AppArmor profile, trimmed.
fn profile_rules() -> Vec<String> {
    read("apparmor/eggkeep-agent")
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
fn agent_unit_runs_as_its_own_user_with_no_privileges() {
    let s = service_settings();
    assert_eq!(only(&s, "User"), "eggkeep");
    assert_eq!(only(&s, "Group"), "eggkeep");
    assert_eq!(only(&s, "NoNewPrivileges"), "yes");
    assert_eq!(
        only(&s, "CapabilityBoundingSet"),
        "",
        "no capability at all"
    );
    assert_eq!(only(&s, "AmbientCapabilities"), "");
}

#[test]
fn agent_unit_sandbox_is_strict() {
    let s = service_settings();
    for (key, value) in [
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateNetwork", "yes"),
        ("IPAddressDeny", "any"),
        ("RemoveIPC", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("RestrictNamespaces", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("LockPersonality", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("SystemCallArchitectures", "native"),
    ] {
        assert_eq!(only(&s, key), value, "{key}");
    }
}

#[test]
fn agent_unit_writes_no_core_dump() {
    // A core file of the Agent would put PINs and key material on disk (ADR-0021, decision 4).
    assert_eq!(only(&service_settings(), "LimitCORE"), "0");
}

#[test]
fn agent_unit_allows_no_device() {
    let s = service_settings();
    assert_eq!(only(&s, "DevicePolicy"), "closed");
    assert!(
        !s.contains_key("DeviceAllow"),
        "the Agent never opens a device itself: {:?}",
        s.get("DeviceAllow")
    );
}

#[test]
fn agent_unit_refuses_to_start_unless_apparmor_enforces_its_profile() {
    let s = service_settings();
    assert_eq!(only(&s, "AppArmorProfile"), "eggkeep-agent");
    let check = only(&s, "ExecStartPre");
    assert!(check.starts_with('+'), "the check needs full privileges");
    assert!(
        check.contains("eggkeep-agent (enforce)"),
        "the check must demand enforce mode, not just a loaded profile: {check}"
    );
    let profile = read("apparmor/eggkeep-agent");
    assert!(profile.contains("profile eggkeep-agent "));
}

/// A permanent fault (a profile that is not enforced, a TPM with an owner password) must not restart
/// the service every second for ever (review finding R-29, #371).
#[test]
fn agent_unit_backs_off_instead_of_restarting_every_second() {
    let s = service_settings();
    assert_eq!(only(&s, "Restart"), "on-failure");
    assert_eq!(only(&s, "RestartSec"), "1");
    assert_eq!(only(&s, "RestartSteps"), "5");
    assert_eq!(only(&s, "RestartMaxDelaySec"), "60");
}

#[test]
fn agent_unit_claims_the_registered_bus_name() {
    let s = service_settings();
    assert_eq!(only(&s, "Type"), "dbus");
    assert_eq!(only(&s, "BusName"), AGENT_BUS_NAME);
}

#[test]
fn agent_user_has_no_login_and_belongs_to_no_group_but_its_own() {
    let sysusers = read("systemd/eggkeep.sysusers");
    let lines: Vec<&str> = sysusers
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .collect();
    let user = lines
        .iter()
        .find(|l| l.starts_with("u eggkeep "))
        .expect("a u line");
    assert!(user.ends_with("/usr/sbin/nologin"), "{user}");
    // No `m` line: the Agent is not in `tss` or any other group that owns a device (R-09, #351).
    assert!(
        !lines.iter().any(|l| l.starts_with("m eggkeep ")),
        "the Agent's user must be in no extra group: {lines:?}"
    );
}

/// The Agent reaches the TPM only through the provider's socket. It has no way to open the device
/// itself, in the unit, in the profile or through a group, so a compromised Agent, or the Howdy
/// child that inherits its profile, cannot send the chip a command of its own (R-09, #351).
#[test]
fn the_agent_cannot_open_the_tpm_device() {
    assert!(!read("systemd/eggkeep-agent.service").contains("tpmrm"));
    // The provider's user is in `tss`; the Agent's is not.
    assert!(!read("systemd/eggkeep.sysusers")
        .lines()
        .any(|l| l.starts_with("m eggkeep ") && l.contains("tss")));
    assert!(!profile_rules().iter().any(|r| r.contains("tpmrm")));
}

#[test]
fn agent_unit_passes_systemd_analyze_verify() {
    let unit = Path::new(SECURITY).join("systemd/eggkeep-agent.service");
    let Some((_, output)) = run_tool(
        "systemd-analyze",
        &["verify", "--man=no", unit.to_str().expect("a path")],
    ) else {
        return;
    };
    // The binary is not installed on the machine that runs the test; every other message about
    // this unit is a defect.
    let defects: Vec<&str> = output
        .lines()
        .filter(|l| l.contains("eggkeep-agent.service") && !l.contains("is not executable"))
        .collect();
    assert!(defects.is_empty(), "{defects:?}");
}

#[test]
fn agent_profile_grants_no_network_but_the_unix_socket() {
    let rules = profile_rules();
    assert!(rules.contains(&"network unix stream,".to_string()));
    assert!(rules.contains(&"deny network inet,".to_string()));
    assert!(rules.contains(&"deny network inet6,".to_string()));
    let allowed: Vec<&String> = rules.iter().filter(|r| r.starts_with("network")).collect();
    // The stream socket is the bus; the datagram socket is the watchdog's one message to the
    // service manager (`agent_profile_allows_the_notify_socket_and_no_other_datagram_path`).
    assert_eq!(
        allowed,
        ["network unix stream,", "network unix dgram,"],
        "no other network rule"
    );
}

/// Found by running the unit in the test VM: under systemd's mount namespace AppArmor sees the
/// path of the bus socket without its leading slash ("disconnected path"), so the rule for
/// `/run/dbus/system_bus_socket` never matches and the Agent cannot connect, unless the profile
/// attaches disconnected paths.
#[test]
fn agent_profile_attaches_disconnected_paths_so_the_bus_socket_rule_matches() {
    let header = profile_rules()
        .into_iter()
        .find(|r| r.starts_with("profile eggkeep-agent "))
        .expect("the profile line");
    assert!(header.contains("attach_disconnected"), "{header}");
    assert!(profile_rules().contains(&"/run/dbus/system_bus_socket rw,".to_string()));
}

#[test]
fn agent_profile_grants_no_capability_and_denies_tracing() {
    let rules = profile_rules();
    assert!(rules.contains(&"deny capability,".to_string()));
    assert!(rules.contains(&"deny ptrace,".to_string()));
    assert!(!rules.iter().any(|r| r.starts_with("capability")));
    assert!(rules.contains(&"deny @{PROC}/*/mem rw,".to_string()));
}

#[test]
fn agent_profile_grants_no_device() {
    let rules = profile_rules();
    let devices: Vec<&String> = rules.iter().filter(|r| r.starts_with("/dev/")).collect();
    // Neither the camera (Howdy runs in the face helper's unit, #272) nor the TPM (R-09, #351).
    assert!(devices.is_empty(), "{devices:?}");
}

/// The profile denies both places where home directories are, and every path it allows lies in a
/// directory of the system, so no rule reaches a home directory under another name
/// (`@{HOME}`, `@{HOMEDIRS}`, `/**`).
#[test]
fn agent_profile_grants_no_home_directory() {
    let rules = profile_rules();
    for rule in ["deny /home/** rwklx,", "deny /root/** rwklx,"] {
        assert!(rules.iter().any(|r| r == rule), "missing {rule}");
    }
    let elsewhere: Vec<&String> = rules
        .iter()
        .filter(|r| {
            ["/", "@", "owner ", "file"]
                .iter()
                .any(|s| r.starts_with(s))
        })
        .filter(|r| {
            ![
                "/usr/libexec/eggkeep/",
                "/run/",
                "/etc/",
                "/var/lib/eggkeep/",
                "@{PROC}/",
            ]
            .iter()
            .any(|system| r.starts_with(system))
        })
        .collect();
    assert!(elsewhere.is_empty(), "{elsewhere:?}");
}

/// The Agent starts no program at all: Howdy runs in the face helper's units, which the Agent only
/// reaches through their two sockets (ADR-0023, amendments of 2026-12-01 and 2026-12-02; #272,
/// #315, R-08).
#[test]
fn the_agent_starts_no_program_and_reaches_howdy_only_through_the_face_helper() {
    let rules = profile_rules();
    let executes: Vec<&String> = rules
        .iter()
        .filter(|r| {
            [" ix", " Cx", " Px", " Ux", " px", " cx", " ux"]
                .iter()
                .any(|m| r.contains(m))
        })
        .collect();
    assert!(executes.is_empty(), "{executes:?}");
    assert!(!rules
        .iter()
        .any(|r| r.contains("python") || r.contains("howdy")));
    let sockets: Vec<&String> = rules
        .iter()
        .filter(|r| r.contains("/run/eggkeep-face/"))
        .collect();
    assert_eq!(
        sockets,
        [
            "/run/eggkeep-face/face.sock rw,",
            "/run/eggkeep-face/enrol.sock rw,"
        ]
    );
}

/// The statements of the AppArmor profile that begin with `prefix`, with their continuation
/// lines joined by one space. A statement ends at a comma outside braces: `member={A,B}` is one.
fn statements(prefix: &str) -> Vec<String> {
    // Not the line that opens the profile, nor the one that closes it.
    let body: Vec<String> = profile_rules()
        .into_iter()
        .filter(|r| !r.starts_with("profile ") && r != "}")
        .collect();
    let text = body.join(" ");
    let (mut found, mut current, mut depth) = (Vec::new(), String::new(), 0_u32);
    for c in text.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                found.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    found.push(current);
    found
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with(prefix))
        .collect()
}

#[test]
fn agent_profile_receives_only_name_owner_changed_the_fprintd_steps_and_loginds_session_signals() {
    let received = statements("dbus receive");
    assert_eq!(received.len(), 8, "eight receive rules: {received:?}");
    // logind's signals for the unlock state manager (#502) and the virtual key (ADR-0025, #533,
    // #567), one member each, from logind's label, on logind's paths only.
    let from_logind: Vec<&String> = received
        .iter()
        .filter(|r| r.contains("path=/org/freedesktop/login1"))
        .collect();
    assert_eq!(from_logind.len(), 6, "{from_logind:?}");
    for (path, interface, member) in [
        (
            "path=/org/freedesktop/login1 ",
            "org.freedesktop.login1.Manager",
            "SessionNew",
        ),
        (
            "path=/org/freedesktop/login1/session/* ",
            "org.freedesktop.login1.Session",
            "Unlock",
        ),
        (
            "path=/org/freedesktop/login1 ",
            "org.freedesktop.login1.Manager",
            "PrepareForSleep",
        ),
        (
            "path=/org/freedesktop/login1 ",
            "org.freedesktop.login1.Manager",
            "SessionRemoved",
        ),
        (
            "path=/org/freedesktop/login1/session/* ",
            "org.freedesktop.login1.Session",
            "Lock",
        ),
        (
            "path=/org/freedesktop/login1/session/* ",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        ),
    ] {
        assert!(
            from_logind.iter().any(|r| r.contains(path)
                && r.contains(&format!("interface={interface} "))
                && r.contains(&format!("member={member} "))
                && r.contains("peer=(label=unconfined)")),
            "{member}: {from_logind:?}"
        );
    }
    assert!(
        received
            .iter()
            .any(|r| r.contains("member=NameOwnerChanged")
                && r.contains("name=org.freedesktop.DBus")),
        "{received:?}"
    );
    assert!(
        // A signal carries the sender's unique name, so a peer given by its well-known name never
        // matches it (the real fprintd showed it: `make vm-test-fingerprint`); the peer is named by
        // its label, and the rule still names the one interface and the one member.
        received
            .iter()
            .any(|r| r.contains("member={VerifyStatus,EnrollStatus}")
                && r.contains("peer=(label=unconfined)")
                && r.contains("interface=net.reactivated.Fprint.Device")),
        "{received:?}"
    );
}

#[test]
fn agent_profile_denies_property_changes_it_never_reads_without_logging() {
    // The Agent's match rules take every signal under logind's path, so the bus also offers it the
    // `PropertiesChanged` of the manager, the users and the seats, which it never acts on. A `deny`
    // rule refuses them without a line in the kernel log and permits nothing (#619, #665).
    let denied = statements("deny dbus receive");
    assert_eq!(denied.len(), 2, "two quiet refusals: {denied:?}");
    for part in [
        "path=/org/freedesktop/login1{,/user/*,/seat/*} ",
        "interface=org.freedesktop.DBus.Properties ",
        "member=PropertiesChanged ",
        "peer=(label=unconfined)",
    ] {
        assert!(denied[0].contains(part), "{part}: {denied:?}");
    }
}

#[test]
fn agent_profile_denies_the_manager_signals_it_never_reads_without_logging() {
    // The same for the manager's signals about users, seats and a shutdown (#743). The three it does
    // read stay allowed.
    let denied = &statements("deny dbus receive")[1];
    for part in [
        "path=/org/freedesktop/login1 ",
        "interface=org.freedesktop.login1.Manager ",
        "member={UserNew,UserRemoved,SeatNew,SeatRemoved,PrepareForShutdown,PrepareForShutdownWithMetadata} ",
        "peer=(label=unconfined)",
    ] {
        assert!(denied.contains(part), "{part}: {denied}");
    }
    for read in ["PrepareForSleep", "SessionNew", "SessionRemoved"] {
        assert!(!denied.contains(read), "{read}");
        assert!(statements("dbus receive")
            .iter()
            .any(|r| r.contains(&format!("member={read} "))));
    }
}

#[test]
fn agent_profile_talks_to_fprintd_and_polkit_and_to_no_other_service() {
    let sends = statements("dbus send");
    for rule in &sends {
        assert!(
            rule.contains("peer=(name=org.freedesktop.DBus)")
                || rule.contains("peer=(name=net.reactivated.Fprint)")
                || rule.contains("path=/io/github/Eggkeep/Agent1")
                || (rule.contains("peer=(name=org.freedesktop.PolicyKit1)")
                    && rule.contains("member=CheckAuthorization"))
                || rule.contains("peer=(name=org.freedesktop.login1)")
                || rule.contains("peer=(name=io.github.Eggkeep.Ctap1)")
                // The prompt's unit (ADR-0034): start it, stop it, and ask which unit a caller is
                // in; no other call to systemd.
                || (rule.contains("peer=(name=org.freedesktop.systemd1)")
                    && rule.contains("interface=org.freedesktop.systemd1.Manager ")
                    && rule.contains(
                        "member={StartUnit,StopUnit,GetUnit,GetUnitByPID,GetUnitByPIDFD} "
                    )),
            "a send rule with another peer: {rule}"
        );
    }
    assert!(sends
        .iter()
        .any(|r| r.contains("peer=(name=net.reactivated.Fprint)")
            && r.contains("interface=net.reactivated.Fprint.{Manager,Device}")));
    assert!(profile_rules().contains(&"/etc/passwd r,".to_string()));
}

/// The virtual key (ADR-0025, decision 3; #533, #567): the Agent asks the CTAP helper to create a
/// user's key and to remove it, and calls nothing else of the helper.
#[test]
fn agent_profile_calls_only_create_key_and_remove_key_on_the_helper() {
    let to_helper: Vec<String> = statements("dbus send")
        .into_iter()
        .filter(|r| r.contains("io.github.Eggkeep.Ctap1"))
        .collect();
    assert_eq!(to_helper.len(), 2, "{to_helper:?}");
    for rule in &to_helper {
        assert!(rule.contains("path=/io/github/Eggkeep/Ctap1 "), "{rule}");
        assert!(
            rule.contains("interface=io.github.Eggkeep.Ctap1 "),
            "{rule}"
        );
        assert!(
            rule.contains("peer=(name=io.github.Eggkeep.Ctap1)"),
            "{rule}"
        );
        assert!(!rule.contains('{'), "no member list: {rule}");
    }
    for member in ["CreateKey", "RemoveKey"] {
        assert!(
            to_helper
                .iter()
                .any(|r| r.contains(&format!("member={member} "))),
            "{member}: {to_helper:?}"
        );
    }
}

/// The Agent asks logind where a `sudo` or `session` caller is (ADR-0023, amendment of 2026-11-23;
/// R-04, #347): one method of the manager, and `GetAll` of a session. For the unlock state manager
/// (#502) it reads a session's user (`Get`), lists who is logged in and takes a delay inhibitor of
/// sleep. Nothing else: it never locks, ends or kills a session.
#[test]
fn the_agent_profile_asks_logind_for_a_session_its_facts_who_is_logged_in_and_a_sleep_delay_and_nothing_else(
) {
    let to_logind: Vec<String> = statements("dbus send")
        .into_iter()
        .filter(|r| r.contains("org.freedesktop.login1"))
        .collect();
    assert_eq!(to_logind.len(), 6, "{to_logind:?}");
    for member in ["ListSessions", "Inhibit", "GetUserByPID"] {
        assert!(
            to_logind
                .iter()
                .any(|r| r.contains("path=/org/freedesktop/login1 ")
                    && r.contains("interface=org.freedesktop.login1.Manager")
                    && r.contains(&format!("member={member} "))),
            "{member}: {to_logind:?}"
        );
    }
    assert!(to_logind
        .iter()
        .any(|r| r.contains("path=/org/freedesktop/login1/session/*")
            && r.contains("interface=org.freedesktop.DBus.Properties")
            && r.contains("member=Get ")));
    let manager = to_logind
        .iter()
        .find(|r| r.contains("member=GetSessionByPID"))
        .expect("the question for the session of a process");
    assert!(
        manager.contains("interface=org.freedesktop.login1.Manager"),
        "{manager}"
    );
    assert!(
        !manager.contains("/session/"),
        "the manager's own path: {manager}"
    );
    assert!(to_logind
        .iter()
        .any(|r| r.contains("path=/org/freedesktop/login1/session/*")
            && r.contains("interface=org.freedesktop.DBus.Properties")
            && r.contains("member=GetAll")));
    for rule in &to_logind {
        assert!(
            rule.contains("peer=(name=org.freedesktop.login1)"),
            "{rule}"
        );
        assert!(!rule.contains('{'), "no member list: {rule}");
        assert!(!rule.contains("/**"), "no deep path: {rule}");
    }
}

/// The polkit rule that lets the Agent claim and scan a fingerprint reader for another user.
#[test]
fn the_polkit_rule_allows_the_agent_exactly_three_fingerprint_actions() {
    let rule = read("polkit/50-eggkeep-agent.rules");
    let code: String = rule
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(code.contains("subject.user == \"eggkeep\""));
    let actions: Vec<&str> = code
        .split('"')
        .filter(|s| s.starts_with("net.reactivated.fprint."))
        .collect();
    assert_eq!(
        actions,
        [
            "net.reactivated.fprint.device.verify",
            "net.reactivated.fprint.device.setusername",
            "net.reactivated.fprint.device.enroll",
            // The second rule, which refuses it to everybody else.
            "net.reactivated.fprint.device.enroll"
        ],
        "verify, setusername and enroll, nothing more"
    );
    assert_eq!(code.matches("polkit.Result.YES").count(), 1);
    assert_eq!(code.matches("polkit.Result.NO;").count(), 1);
    assert!(
        !code.contains("polkit.Result.AUTH"),
        "no other result is given"
    );
}

/// R-30, #372: the polkit rule answers yes only to the Agent's own service. A process that runs as
/// the Agent's user in another unit (a helper such as Howdy's, #272), outside any system unit, or
/// able to gain privileges gets no answer from the rule, and polkit's default (no) applies; for enrolling
/// the second rule says no itself. The rules are run by node against a stand-in for polkit's objects; without node the test is skipped.
#[test]
fn the_polkit_rule_answers_only_the_agents_own_service() {
    let rule = Path::new(SECURITY).join("polkit/50-eggkeep-agent.rules");
    let script = format!(
        r#"
        const rules = [];
        const polkit = {{ Result: {{ YES: "yes", NO: "no" }}, addRule: (f) => {{ rules.push(f); }} }};
        // The first rule with an answer decides, as in polkit.
        const rule = (action, subject) => rules.map((r) => r(action, subject)).find((a) => a);
        eval(require("fs").readFileSync({path:?}, "utf8"));
        const agent = {{ user: "eggkeep", system_unit: "eggkeep-agent.service", no_new_privileges: true }};
        const cases = [
          [agent, "yes"],
          [{{ ...agent, system_unit: "eggkeep-howdy.service" }}, "none"],
          [{{ ...agent, system_unit: "user-988.service" }}, "none"],
          [{{ user: "eggkeep" }}, "none"],
          [{{ ...agent, no_new_privileges: false }}, "none"],
          [{{ ...agent, user: "anna" }}, "none"],
        ];
        for (const action of ["net.reactivated.fprint.device.verify",
                              "net.reactivated.fprint.device.setusername",
                              "net.reactivated.fprint.device.enroll"]) {{
          for (const [subject, answer] of cases) {{
            const want = answer === "none" && action.endsWith(".enroll") ? "no" : answer;
            const got = rule({{ id: action }}, subject) ?? "none";
            if (got !== want) {{
              console.log(action + " " + JSON.stringify(subject) + ": " + got + ", not " + want);
              process.exitCode = 1;
            }}
          }}
        }}
        if ((rule({{ id: "org.freedesktop.login1.reboot" }}, agent) ?? "none") !== "none") {{
          console.log("another action is answered");
          process.exitCode = 1;
        }}
        "#,
        path = rule.to_str().expect("a path")
    );
    let Some((ok, output)) = run_tool("node", &["-e", &script]) else {
        return;
    };
    assert!(ok, "{output}");
}

/// What the rule file `file` answers, run by node against a stand-in for polkit's objects that asks the
/// rules in their order and takes the first answer, as polkit does. `cases` is JavaScript: a list of
/// `[action, subject, answer]`. Without node the test that calls this is skipped.
fn rules_answer(file: &str, cases: &str) {
    let path = Path::new(SECURITY).join(file);
    let script = format!(
        r#"
        const rules = [];
        const polkit = {{ Result: {{ YES: "yes", NO: "no" }}, addRule: (f) => {{ rules.push(f); }} }};
        eval(require("fs").readFileSync({path:?}, "utf8"));
        const ask = (action, subject) => {{
          for (const rule of rules) {{
            const answer = rule({{ id: action }}, subject);
            if (answer) return answer;
          }}
          return "none";
        }};
        const fprint = "net.reactivated.fprint.device.";
        const agent = {{ user: "eggkeep", system_unit: "eggkeep-agent.service", no_new_privileges: true }};
        // What polkit 124 of Ubuntu 24.04 says of the Agent: the unit is null, no_new_privileges is missing.
        const on2404 = {{ user: "eggkeep", system_unit: null }};
        for (const [action, subject, want] of {cases}) {{
          const got = ask(action, subject);
          if (got !== want) {{
            console.log(action + " " + JSON.stringify(subject) + ": " + got + ", not " + want);
            process.exitCode = 1;
          }}
        }}
        "#,
        path = path.to_str().expect("a path")
    );
    let Some((ok, output)) = run_tool("node", &["-e", &script]) else {
        return;
    };
    assert!(ok, "{file}: {output}");
}

/// Both files of fingerprint rules: the strict one and the one of Ubuntu 24.04.
const FINGER_RULES: [&str; 2] = [
    "polkit/50-eggkeep-agent.rules",
    "polkit/ubuntu-24.04/50-eggkeep-agent.rules",
];

/// P-43: fprintd's own answer for enrolling and deleting is the account password (`auth_self_keep`), so a
/// person who knows that password and not the PIN could add a finger, which then counts as the owner's.
#[test]
fn nobody_but_the_agents_service_may_enrol_a_finger_with_fprintd() {
    for file in FINGER_RULES {
        rules_answer(
            file,
            r#"[
              [fprint + "enroll", { user: "anna", system_unit: null }, "no"],
              [fprint + "enroll", { user: "anna", system_unit: "user@1000.service", no_new_privileges: true }, "no"],
              [fprint + "enroll", { user: "eggkeep-ctap", system_unit: "eggkeep-ctap.service", no_new_privileges: true }, "no"],
              [fprint + "enroll", { ...agent, system_unit: "eggkeep-face@1000.service" }, "no"],
            ]"#,
        );
    }
}

/// The refusal above is for enrolling alone: the Agent keeps its three actions, and what fprintd and
/// every other service ask about anybody else stays as it was.
#[test]
fn the_agents_service_may_still_enrol_and_verify() {
    for (file, subject) in FINGER_RULES.iter().zip(["agent", "on2404"]) {
        rules_answer(
            file,
            &format!(
                r#"[
                  [fprint + "verify", {subject}, "yes"],
                  [fprint + "setusername", {subject}, "yes"],
                  [fprint + "enroll", {subject}, "yes"],
                  [fprint + "verify", {{ user: "anna" }}, "none"],
                  [fprint + "setusername", {{ user: "anna" }}, "none"],
                  ["org.freedesktop.login1.reboot", {{ user: "anna" }}, "none"],
                  ["org.freedesktop.login1.reboot", {subject}, "none"],
                ]"#
            ),
        );
    }
}

#[test]
fn agent_profile_parses() {
    let profile = Path::new(SECURITY).join("apparmor/eggkeep-agent");
    let Some((ok, output)) = run_tool(
        "apparmor_parser",
        &["-Q", "-K", profile.to_str().expect("a path")],
    ) else {
        return;
    };
    assert!(ok, "apparmor_parser refused the profile: {output}");
}

#[test]
fn agent_unit_is_dbus_activatable() {
    let s = settings_of("dbus/io.github.Eggkeep.Agent1.service", "D-BUS Service");
    assert_eq!(only(&s, "Name"), AGENT_BUS_NAME);
    assert_eq!(only(&s, "SystemdService"), "eggkeep-agent.service");
    assert_eq!(only(&s, "Exec"), "/bin/false");
    assert_eq!(only(&s, "User"), "root");
}

#[test]
fn activation_file_and_unit_name_the_same_bus_name() {
    let dbus_name = only(
        &settings_of("dbus/io.github.Eggkeep.Agent1.service", "D-BUS Service"),
        "Name",
    );
    let unit_bus_name = only(&service_settings(), "BusName");
    assert_eq!(dbus_name, unit_bus_name);
}

#[test]
fn agent_unit_orders_before_the_display_manager() {
    let s = settings_of("systemd/eggkeep-agent.service", "Unit");
    assert_eq!(only(&s, "Before"), "display-manager.service");
    assert_eq!(only(&s, "After"), "dbus.socket");
}

#[test]
fn agent_unit_restarts_after_a_pause_and_has_no_start_limit() {
    let s = service_settings();
    assert_eq!(only(&s, "Restart"), "on-failure");
    assert_eq!(only(&s, "RestartSec"), "1");

    let u = settings_of("systemd/eggkeep-agent.service", "Unit");
    assert_eq!(only(&u, "StartLimitIntervalSec"), "0");

    let s_keys: Vec<String> = s.keys().cloned().collect();
    assert!(
        !s_keys.contains(&"StartLimitIntervalSec".to_string()),
        "StartLimitIntervalSec should not be in [Service]"
    );
}

#[test]
fn agent_unit_has_a_watchdog_that_only_the_main_process_may_feed() {
    let s = service_settings();
    assert_eq!(only(&s, "WatchdogSec"), "30s");
    assert_eq!(only(&s, "NotifyAccess"), "main");
}

#[test]
fn agent_profile_allows_the_notify_socket_and_no_other_datagram_path() {
    let profile = read("apparmor/eggkeep-agent");
    let rules: Vec<&str> = profile
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    assert!(rules.contains(&"/run/systemd/notify w,"));
    assert!(rules.contains(&"network unix dgram,"));
    // Nothing else under /run is writable but logind's sleep inhibitor, a FIFO the Agent receives
    // and closes (#502), and the login screen's line, one fixed setting that names nobody (#859); no
    // other socket family is granted.
    let writes_to_run: Vec<&&str> = rules
        .iter()
        .filter(|l| l.starts_with("/run/") && l.ends_with(" w,"))
        .collect();
    assert_eq!(
        writes_to_run,
        [
            &"/run/systemd/notify w,",
            &"/run/systemd/inhibit/*.ref w,",
            &"/run/eggkeep/login.conf w,",
        ]
    );
    assert!(!rules.iter().any(|l| l.starts_with("network inet")));
}

#[test]
fn agent_unit_bounds_its_memory_tasks_and_open_files() {
    let s = service_settings();
    assert_eq!(only(&s, "MemoryMax"), "1G");
    // R-28, #370: PIN material never goes to swap.
    assert_eq!(only(&s, "MemorySwapMax"), "0");
    assert_eq!(only(&s, "TasksMax"), "128");
    assert_eq!(only(&s, "LimitNOFILE"), "1024");
}

#[test]
fn agent_unit_shares_no_ipc_or_keyring_and_binds_no_internet_socket() {
    let s = service_settings();
    assert_eq!(only(&s, "PrivateIPC"), "yes");
    assert_eq!(only(&s, "KeyringMode"), "private");
    assert_eq!(only(&s, "SocketBindDeny"), "any");
    // Without the BPF security module, which Ubuntu does not enable, systemd refuses to start a
    // unit that restricts file systems; the Agent would never run.
    assert!(!s.contains_key("RestrictFileSystems"));
}

#[test]
fn agent_profile_denies_unix_sockets_in_the_abstract_namespace() {
    let rules = profile_rules();
    assert!(rules
        .iter()
        .any(|r| r == "deny unix (connect, send) peer=(addr=@**),"));
    assert!(rules.iter().any(|r| r == "deny unix (listen) addr=@**,"));
}

#[test]
fn agent_profile_lets_the_agent_read_its_own_label_and_nothing_else_of_proc() {
    let rules = profile_rules();
    assert!(rules
        .iter()
        .any(|r| r == "@{PROC}/@{pid}/attr/{,apparmor/}current r,"));
    // The rule names the label files only, not the process's other files.
    assert!(!rules
        .iter()
        .any(|r| r.starts_with("@{PROC}/@{pid}/") && r.contains("**")));
}

#[test]
fn every_polkit_action_asks_for_the_persons_own_password_in_front_only() {
    let policy = read("polkit/io.github.Eggkeep.policy");
    let actions: Vec<&str> = policy.split("<action ").skip(1).collect();
    let ids: Vec<&str> = actions.iter().filter_map(|a| a.split('"').nth(1)).collect();
    let names =
        ["reset", "end-pin-lock", "set-first-pin"].map(|name| format!("io.github.Eggkeep.{name}"));
    assert_eq!(ids, names);
    for action in actions {
        for line in [
            "<allow_any>no</allow_any>",
            "<allow_inactive>no</allow_inactive>",
            "<allow_active>auth_self</allow_active>",
            r#"<annotate key="org.freedesktop.policykit.owner">unix-user:eggkeep</annotate>"#,
        ] {
            assert!(action.contains(line), "{line}");
        }
    }
}
