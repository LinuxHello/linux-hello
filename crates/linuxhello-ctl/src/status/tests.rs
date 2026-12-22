//! Tests of `status` and `doctor` on temporary policy trees.

use super::*;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Mutex;

use super::firmware::{
    ADVICE, AT_STAKE, LIST_DAMAGED, NOTHING_AT_STAKE, PASSKEYS_AT_STAKE, PASSKEY_ADVICE,
    PIN_RECORD_FILE, UNLISTED,
};
use crate::ask::Reported;
use linuxhello_agent::credindex::CredentialIndex;
use tempfile::TempDir;

/// The strict admin text of the loader tests: `sudo` needs two factors and has two methods.
const STRICT_ADMIN: &[u8] = b"[pin]\nmin_length = 12\n\
    [context.sudo]\nmethods = [\"pin\", \"fingerprint\"]\nfactors = 2\n\
    [rp_class.bank]\nmatch = [\"bank.example\"]\nfactors = 2\nrequire_second_credential = true\n";

/// A temporary tree: the admin directory, the state directory and the uid that owns them.
struct Tree {
    /// Keeps the directory alive.
    tmp: TempDir,
    /// The admin policy directory.
    admin: PathBuf,
    /// The state directory for the user layers.
    users: PathBuf,
    /// The uid of the test's own user, which owns the directories.
    uid: u32,
}

/// Builds the tree: parent 0755, admin directory 0755, state directory 0755.
fn tree() -> Tree {
    let tmp = crate::private_tempdir();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let admin = tmp.path().join("admin.d");
    fs::create_dir(&admin).unwrap();
    fs::set_permissions(&admin, fs::Permissions::from_mode(0o755)).unwrap();
    let users = tmp.path().join("users");
    fs::create_dir(&users).unwrap();
    let uid = fs::metadata(&admin).unwrap().uid();
    Tree {
        tmp,
        admin,
        users,
        uid,
    }
}

/// Writes `content` to `path` with mode 0644.
fn write(path: &Path, content: &[u8]) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
}

/// Writes the layer of `uid` in the state directory.
fn store(tree: &Tree, uid: u32, content: &[u8]) {
    let dir = tree.users.join(uid.to_string());
    fs::create_dir_all(&dir).unwrap();
    write(&dir.join("policy.toml"), content);
}

/// A passwd text with anna (1000).
const PASSWD: &str = "anna:x:1000:1000::/home/anna:/bin/sh\n";

/// A machine that answers from a table and records every call. `all_ok` is a healthy one.
struct FakeHost {
    /// What the Agent's `GetStatus` answers; `None`: the Agent cannot be asked.
    agent: Option<Vec<Reported>>,
    /// What systemd says about the Agent's unit: active or not; `None`: systemd cannot be asked.
    unit: Option<bool>,
    /// Whether fprintd has a reader; `None`: the bus cannot be asked.
    reader: Option<bool>,
    /// The text of each readable file, by path; a path that is absent cannot be read.
    files: HashMap<&'static str, String>,
    /// Every question asked, in order: `agent GetStatus`, `systemd <unit>`, `fprintd
    /// GetDefaultDevice` or `read <path>`.
    calls: Mutex<Vec<String>>,
}

impl FakeHost {
    /// The Agent reports nothing, the unit is active, the profile enforces, the fingerprint
    /// service has a device and Howdy is installed.
    fn all_ok() -> Self {
        Self {
            agent: Some(Vec::new()),
            unit: Some(true),
            reader: Some(true),
            files: HashMap::from([
                (
                    "/sys/kernel/security/apparmor/profiles",
                    "linuxhello-agent (enforce)\nother (enforce)\n".to_string(),
                ),
                ("/etc/howdy/config.ini", String::new()),
            ]),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// The same machine, but the Agent answers `agent` (`None`: it cannot be asked).
    fn with_agent(mut self, agent: Option<Vec<Reported>>) -> Self {
        self.agent = agent;
        self
    }

    /// The same machine, but systemd answers `unit` for the Agent's unit.
    fn with_unit(mut self, unit: Option<bool>) -> Self {
        self.unit = unit;
        self
    }

    /// The same machine, but fprintd answers `reader`.
    fn with_reader(mut self, reader: Option<bool>) -> Self {
        self.reader = reader;
        self
    }

    /// The same machine, but the file at `path` holds `text`.
    fn with_file(mut self, path: &'static str, text: &str) -> Self {
        self.files.insert(path, text.to_string());
        self
    }

    /// The same machine, but the file at `path` cannot be read.
    fn without_file(mut self, path: &'static str) -> Self {
        self.files.remove(path);
        self
    }

    /// The calls made so far.
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// Records one question.
    fn asked(&self, what: String) {
        self.calls.lock().unwrap().push(what);
    }
}

impl Host for FakeHost {
    fn agent_status(&self) -> Option<Vec<Reported>> {
        self.asked("agent GetStatus".to_string());
        self.agent.clone()
    }

    fn unit_active(&self, unit: &str) -> Option<bool> {
        self.asked(format!("systemd {unit}"));
        self.unit
    }

    fn fingerprint_reader(&self) -> Option<bool> {
        self.asked("fprintd GetDefaultDevice".to_string());
        self.reader
    }

    fn read(&self, path: &Path) -> Option<String> {
        let path = path.to_str().unwrap();
        self.asked(format!("read {path}"));
        self.files.get(path).cloned()
    }
}

/// One condition as the Agent reports it.
fn said(code: &str, severity: &str, sentence: &str) -> Reported {
    Reported {
        code: code.to_string(),
        severity: severity.to_string(),
        sentence: sentence.to_string(),
    }
}

/// Runs the command with `words` on a healthy machine and returns (exit code, stdout, stderr).
fn go(tree: &Tree, users: &Path, words: &[&str]) -> (u8, String, String) {
    go_on(&FakeHost::all_ok(), tree, users, words)
}

/// Runs the command with `words` on `host` and returns (exit code, stdout, stderr).
fn go_on(host: &FakeHost, tree: &Tree, users: &Path, words: &[&str]) -> (u8, String, String) {
    let args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(
        &args,
        host,
        &tree.admin,
        tree.uid,
        users,
        PASSWD,
        &mut out,
        &mut err,
    );
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The tree with the strict admin layer and a damaged layer for anna: PIN-only, `sudo` unsatisfiable.
fn damaged() -> Tree {
    let t = tree();
    write(&t.admin.join("10-site.toml"), STRICT_ADMIN);
    store(&t, 1000, b"invalid = toml");
    t
}

#[test]
fn status_prints_one_line_per_condition_with_code_severity_and_sentence() {
    let t = damaged();
    let (code, out, _) = go(&t, &t.users, &["status", "--user", "anna"]);
    assert_eq!(code, 0);
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "policy-pin-only  severe  Biometric sign-in is off because a policy file failed to load.",
            "context-unsatisfiable: sudo  severe  sudo cannot be unlocked with the configured methods.",
        ]
    );
}

#[test]
fn status_never_prints_a_file_name() {
    let t = damaged();
    let (_, out, err) = go(&t, &t.users, &["status", "--user", "1000"]);
    let tmp = t.tmp.path().to_str().unwrap();
    for text in [&out, &err] {
        assert!(!text.contains("10-site.toml"));
        assert!(!text.contains("policy.toml"));
        assert!(!text.contains(tmp));
    }
}

#[test]
fn status_with_no_conditions_says_so_and_exits_zero() {
    let t = tree();
    let (code, out, _) = go(&t, &t.users, &["status", "--user", "1000"]);
    assert_eq!((code, out.as_str()), (0, "no conditions\n"));
}

#[test]
fn doctor_exits_nonzero_and_names_the_file_for_a_policy_that_does_not_parse() {
    let t = tree();
    write(&t.admin.join("10-site.toml"), b"invalid = toml");
    let (code, out, _) = go(&t, &t.users, &["doctor"]);
    assert_eq!(code, 1);
    assert!(out.contains("[admin] policy-pin-only"));
    assert!(out.contains("10-site.toml"));
    assert!(out.contains("fix: Fix or remove the file named above, then run doctor again."));
}

#[test]
fn doctor_reports_an_unsatisfiable_context_by_name() {
    let t = damaged();
    let (code, out, _) = go(&t, &t.users, &["doctor"]);
    assert_eq!(code, 1);
    assert!(out.contains("[uid 1000] context-unsatisfiable: sudo"));
}

#[test]
fn doctor_with_a_clean_policy_prints_ok_and_exits_zero() {
    let t = tree();
    store(&t, 1000, b"[pin]\nlockout_attempts = 3");
    let (code, out, _) = go(&t, &t.users, &["doctor"]);
    assert_eq!((code, out.as_str()), (0, "ok\n"));
}

#[test]
fn doctor_reports_an_unreadable_state_directory_as_a_condition_not_a_clean_run() {
    let t = tree();
    let not_a_directory = t.tmp.path().join("file");
    write(&not_a_directory, b"");
    let (code, out, _) = go(&t, &not_a_directory, &["doctor"]);
    assert_eq!(code, 1);
    assert!(out.contains("status-fact-unreadable: the state directory"));
}

#[test]
fn conditions_come_in_the_fixed_order_not_discovery_order() {
    let t = tree();
    write(
        &t.admin.join("10-site.toml"),
        b"[context.unlock]\nmethods = [\"pin\"]\nfactors = 2\n\
          [context.login]\nmethods = [\"pin\"]\nfactors = 2\n",
    );
    store(&t, 1000, b"invalid = toml");
    let (_, out, _) = go(&t, &t.users, &["status", "--user", "1000"]);
    let codes: Vec<&str> = out.lines().map(|l| l.split("  ").next().unwrap()).collect();
    assert_eq!(
        codes,
        [
            "policy-pin-only",
            "context-unsatisfiable: login",
            "context-unsatisfiable: unlock"
        ]
    );
}

/// Every path under `dir` with its mode, size and modification time.
fn snapshot(dir: &Path, into: &mut Vec<(PathBuf, u32, u64, i64, i64)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        let meta = fs::symlink_metadata(&path).unwrap();
        into.push((
            path.clone(),
            meta.mode(),
            meta.size(),
            meta.mtime(),
            meta.mtime_nsec(),
        ));
        if meta.is_dir() {
            snapshot(&path, into);
        }
    }
}

#[test]
fn status_and_doctor_never_write() {
    let t = damaged();
    let (mut before, mut after) = (Vec::new(), Vec::new());
    snapshot(t.tmp.path(), &mut before);
    go(&t, &t.users, &["status", "--user", "1000"]);
    go(&t, &t.users, &["doctor"]);
    snapshot(t.tmp.path(), &mut after);
    assert!(!before.is_empty());
    assert_eq!(before, after);
}

#[test]
fn status_with_a_name_that_does_not_resolve_is_a_usage_error() {
    let t = tree();
    let (code, out, err) = go(&t, &t.users, &["status", "--user", "nobody-like-this"]);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(err.contains(USAGE));
}

/// A tree with a sound admin layer, so that only the machine's facts can fail.
fn sound_tree() -> Tree {
    let t = tree();
    write(&t.admin.join("10-sound.toml"), b"[pin]\nmin_length = 12\n");
    t
}

#[test]
fn doctor_is_ok_when_every_probe_is_fine() {
    let t = sound_tree();
    let (code, out, _) = go(&t, &t.users, &["doctor"]);
    assert_eq!((code, out.trim()), (0, "ok"));
}

#[test]
fn doctor_reports_an_inactive_agent_unit() {
    let t = sound_tree();
    let host = FakeHost::all_ok().with_unit(Some(false));
    let (code, out, _) = go_on(&host, &t, &t.users, &["doctor"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("agent-unit-inactive  severe  The Linux Hello Agent is not running."),
        "{out}"
    );
    assert!(
        out.contains("fix: Run `systemctl status linuxhello-agent` and read why it stopped."),
        "{out}"
    );
}

#[test]
fn doctor_reports_a_profile_that_is_not_enforcing() {
    let t = sound_tree();
    let complain = FakeHost::all_ok().with_file(
        "/sys/kernel/security/apparmor/profiles",
        "linuxhello-agent (complain)\n",
    );
    let (code, out, _) = go_on(&complain, &t, &t.users, &["doctor"]);
    assert_eq!(code, 1);
    assert!(out.contains("agent-profile-not-enforcing"), "{out}");
    assert!(out.contains("detail: in complain mode"), "{out}");

    let missing = FakeHost::all_ok().with_file(
        "/sys/kernel/security/apparmor/profiles",
        "other (enforce)\n",
    );
    let (code, out, _) = go_on(&missing, &t, &t.users, &["doctor"]);
    assert_eq!(code, 1);
    assert!(out.contains("detail: not loaded"), "{out}");
}

#[test]
fn doctor_reports_unavailable_methods() {
    let t = sound_tree();
    let host = FakeHost::all_ok()
        .with_reader(Some(false))
        .without_file("/etc/howdy/config.ini");
    let (code, out, _) = go_on(&host, &t, &t.users, &["doctor"]);
    assert_eq!(code, 1);
    assert!(out.contains("method-unavailable: fingerprint"), "{out}");
    assert!(out.contains("method-unavailable: face"), "{out}");
}

#[test]
fn a_probe_that_cannot_run_is_a_condition_not_a_clean_result() {
    let t = sound_tree();
    let cases = [
        (
            FakeHost::all_ok().with_unit(None),
            "status-fact-unreadable: the agent unit",
        ),
        (
            FakeHost::all_ok().without_file("/sys/kernel/security/apparmor/profiles"),
            "status-fact-unreadable: the AppArmor profile list",
        ),
        (
            FakeHost::all_ok().with_reader(None),
            "status-fact-unreadable: the fingerprint service",
        ),
    ];
    for (host, code_text) in cases {
        let (code, out, _) = go_on(&host, &t, &t.users, &["doctor"]);
        assert_eq!(code, 1, "{code_text}");
        assert!(out.contains(code_text), "{out}");
        assert!(!out.trim().ends_with("ok"), "{out}");
    }
}

#[test]
fn status_probes_nothing() {
    let t = sound_tree();
    let host = FakeHost::all_ok();
    let (code, _, _) = go_on(&host, &t, &t.users, &["status", "--user", "1000"]);
    assert_eq!(code, 0);
    assert_eq!(host.calls(), Vec::<String>::new());
}

#[test]
fn doctor_probes_only_the_named_services_and_files() {
    let t = sound_tree();
    let host = FakeHost::all_ok();
    go_on(&host, &t, &t.users, &["doctor"]);
    assert_eq!(
        host.calls(),
        vec![
            "systemd linuxhello-agent.service".to_string(),
            "read /sys/kernel/security/apparmor/profiles".to_string(),
            "fprintd GetDefaultDevice".to_string(),
            "read /etc/howdy/config.ini".to_string(),
        ]
    );
}

/// What the Agent's `GetStatus` answers when the policy is damaged and `sudo` cannot be satisfied.
fn agent_says() -> Vec<Reported> {
    vec![
        said(
            "policy-pin-only",
            "severe",
            "Biometric sign-in is off because a policy file failed to load.",
        ),
        said(
            "context-unsatisfiable: sudo",
            "severe",
            "sudo cannot be unlocked with the configured methods.",
        ),
    ]
}

#[test]
fn status_without_a_user_shows_what_the_agent_says() {
    let t = sound_tree();
    let host = FakeHost::all_ok().with_agent(Some(agent_says()));
    let (code, out, _) = go_on(&host, &t, &t.users, &["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("policy-pin-only  severe  Biometric sign-in is off"));
    assert!(out.contains("context-unsatisfiable: sudo  severe"));
    assert!(!out.contains("agent-unreachable"));
    assert_eq!(host.calls(), vec!["agent GetStatus".to_string()]);
}

#[test]
fn status_without_a_user_says_no_conditions_for_an_empty_answer() {
    let t = sound_tree();
    let host = FakeHost::all_ok().with_agent(Some(vec![]));
    let (_, out, _) = go_on(&host, &t, &t.users, &["status"]);
    assert_eq!(out, "no conditions\n");
}

#[test]
fn an_agent_that_does_not_answer_is_a_condition_and_the_files_are_read() {
    let t = damaged();
    {
        let host = FakeHost::all_ok().with_agent(None);
        let host = host.with_file(
            "/proc/self/status",
            "Name:\tx\nUid:\t1000\t1001\t1002\t1003\n",
        );
        let (code, out, _) = go_on(&host, &t, &t.users, &["status"]);
        assert_eq!(code, 0);
        assert!(out.starts_with("agent-unreachable  severe  "), "{out}");
        assert!(out.contains("policy-pin-only  severe"), "{out}");
        assert!(out.contains("context-unsatisfiable: sudo  severe"), "{out}");
        assert!(
            !out.contains(t.tmp.path().to_str().unwrap()),
            "no file name: {out}"
        );
    }
}

#[test]
fn an_unknown_caller_is_a_condition_not_a_clean_result() {
    let t = sound_tree();
    let host = FakeHost::all_ok().with_agent(None);
    let (_, out, _) = go_on(&host, &t, &t.users, &["status"]);
    assert!(out.starts_with("agent-unreachable"), "{out}");
    assert!(
        out.contains("status-fact-unreadable: the caller's user id"),
        "{out}"
    );
    assert!(!out.contains("no conditions"));
}

/// Seconds since the Unix epoch now, by the system clock.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Writes the Agent's lockout file beside the state directory with `records` as
/// `(uid, failures, locked_until)`, mode 0600.
fn lockout_file(tree: &Tree, records: &[(u32, u32, u64)]) -> PathBuf {
    let mut text = String::new();
    for (uid, failures, until) in records {
        text.push_str(&format!(
            "[[record]]\nuid = {uid}\nfailures = {failures}\nlockouts = 1\nlocked_until = {until}\n"
        ));
    }
    let path = tree.tmp.path().join("pinlock.toml");
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn status_for_a_user_whose_pin_is_locked_says_for_how_long() {
    let tree = tree();
    lockout_file(&tree, &[(1000, 0, now() + 500), (1001, 0, now() + 5000)]);
    let (code, out, _) = go(&tree, &tree.users, &["status", "--user", "anna"]);
    assert_eq!(code, 0);
    assert_eq!(
        out, "pin-locked  warning  Your PIN is locked for 9 more minutes.\n",
        "only anna's own lock, in whole minutes"
    );
}

#[test]
fn a_lockout_that_has_ended_is_not_a_condition() {
    let tree = tree();
    lockout_file(&tree, &[(1000, 1, now().saturating_sub(10))]);
    let (_, out, _) = go(&tree, &tree.users, &["status", "--user", "1000"]);
    assert_eq!(out, "no conditions\n");
}

#[test]
fn doctor_names_each_locked_user() {
    let tree = sound_tree();
    lockout_file(&tree, &[(1000, 0, now() + 120), (1002, 0, now() + 60)]);
    let (code, out, _) = go_on(&FakeHost::all_ok(), &tree, &tree.users, &["doctor"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("[uid 1000] pin-locked  warning  Your PIN is locked for 2 more minutes."),
        "{out}"
    );
    assert!(
        out.contains("[uid 1002] pin-locked  warning  Your PIN is locked for 1 more minute."),
        "{out}"
    );
}

#[test]
fn a_lockout_file_that_cannot_be_trusted_is_reported_as_damaged_not_as_no_lock() {
    let tree = tree();
    let path = lockout_file(&tree, &[(1000, 0, now() + 500)]);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let (_, out, _) = go(&tree, &tree.users, &["status", "--user", "anna"]);
    assert_eq!(
        out,
        format!(
            "pin-lock-damaged  severe  {}\n",
            linuxhello_dbus::status::PIN_LOCK_DAMAGED_SENTENCE
        )
    );
}

// `doctor --before-firmware-update` (firmware.rs).

/// Two local accounts for the firmware check: anna (1000) and ben (1001).
const TWO_USERS: &str = "anna:x:1000:1000::/home/anna:/bin/sh\nben:x:1001:1001::/b:/bin/sh\n";

/// Runs `linuxhello-ctl` with `words` on the state directory `users` and returns (exit code,
/// stdout, stderr).
fn go_firmware(host: &FakeHost, tree: &Tree, users: &Path, words: &[&str]) -> (u8, String, String) {
    let args: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(
        &args,
        host,
        &tree.admin,
        tree.uid,
        users,
        TWO_USERS,
        &mut out,
        &mut err,
    );
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The words of the check.
const CHECK: &[&str] = &["doctor", "--before-firmware-update"];

/// Writes a file named `name` in the directory of `uid`.
fn put_file(tree: &Tree, uid: u32, name: &str) {
    let dir = tree.users.join(uid.to_string());
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), b"x = 1\n").unwrap();
}

#[test]
fn before_a_firmware_update_doctor_names_each_user_whose_pin_key_the_tpm_holds() {
    let t = tree();
    put_file(&t, 1001, PIN_RECORD_FILE);
    put_file(&t, 1000, PIN_RECORD_FILE);
    put_file(&t, 1002, "policy.toml");
    fs::create_dir(t.users.join("not-a-uid")).unwrap();
    let (code, out, err) = go_firmware(&FakeHost::all_ok(), &t, &t.users, CHECK);
    assert_eq!((code, err.as_str()), (0, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec![
            AT_STAKE,
            "  uid 1000 (anna)",
            "  uid 1001 (ben)",
            ADVICE,
            UNLISTED
        ]
    );
    assert!(!out.contains("1002"), "a policy layer alone is no PIN key");
}

#[test]
fn before_a_firmware_update_doctor_says_when_no_pin_key_is_at_stake() {
    let t = tree();
    put_file(&t, 1000, "policy.toml");
    let (code, out, _) = go_firmware(&FakeHost::all_ok(), &t, &t.users, CHECK);
    assert_eq!((code, out.trim()), (0, NOTHING_AT_STAKE));
    let missing = t.users.join("none");
    let (code, out, _) = go_firmware(&FakeHost::all_ok(), &t, &missing, CHECK);
    assert_eq!((code, out.trim()), (0, NOTHING_AT_STAKE));
    assert!(!missing.exists(), "the check creates nothing");
}

#[test]
fn before_a_firmware_update_doctor_does_not_say_nothing_is_at_stake_when_it_cannot_read() {
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        return;
    }
    let t = tree();
    put_file(&t, 1000, PIN_RECORD_FILE);
    fs::set_permissions(&t.users, fs::Permissions::from_mode(0o000)).unwrap();
    let (code, out, err) = go_firmware(&FakeHost::all_ok(), &t, &t.users, CHECK);
    fs::set_permissions(&t.users, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code, 1);
    assert!(out.is_empty(), "nothing on stdout: {out}");
    assert!(err.contains(&t.users.display().to_string()), "{err}");
}

#[test]
fn before_a_firmware_update_doctor_asks_no_service_and_writes_nothing() {
    let t = tree();
    put_file(&t, 1000, PIN_RECORD_FILE);
    put_file(&t, 1000, "policy.toml");
    let (mut before, mut after) = (Vec::new(), Vec::new());
    snapshot(t.tmp.path(), &mut before);
    let host = FakeHost::all_ok();
    go_firmware(&host, &t, &t.users, CHECK);
    snapshot(t.tmp.path(), &mut after);
    assert_eq!(host.calls(), Vec::<String>::new());
    assert_eq!(after, before);
}

#[test]
fn before_a_firmware_update_doctor_takes_no_other_word() {
    let t = tree();
    for words in [
        &["doctor", "--before-firmware-update", "x"][..],
        &["doctor", "--before"][..],
    ] {
        let (code, out, err) = go_firmware(&FakeHost::all_ok(), &t, &t.users, words);
        assert_eq!(code, 2, "{words:?}");
        assert!(out.is_empty() && err.contains("--before-firmware-update"));
    }
}

/// Adds a resident passkey of `uid` for `rp_id` to its Credential Index, as text in the Agent's
/// format: a drift from it makes the index untrusted, and the tests below fail.
fn put_passkey(tree: &Tree, uid: u32, rp_id: &str, n: u8) {
    let path = CredentialIndex::new(&tree.users, tree.uid).path(uid);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut text = fs::read_to_string(&path).unwrap_or_else(|_| "version = 1\n".into());
    text += &format!(
        "[[credential]]\nhandle = \"{}\"\nrp_id = \"{rp_id}\"\nrp_id_hash = \"{}\"\n\
         user_id = \"{n:02x}\"\nuser_name = \"secret-account-name\"\nprovider = \"tpm\"\n\
         created_at = 1\nsite_key_public = \"01\"\nsite_key_private = \"02\"\n\
         key_public = \"03\"\nkey_private = \"04\"\n",
        format!("{n:02x}").repeat(16),
        "00".repeat(32),
    );
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn before_a_firmware_update_doctor_names_the_websites_whose_passkeys_the_tpm_holds() {
    let t = tree();
    put_file(&t, 1000, PIN_RECORD_FILE);
    put_passkey(&t, 1000, "github.com", 1);
    put_passkey(&t, 1000, "github.com", 2);
    put_passkey(&t, 1000, "bank.example", 3);
    // A user whose PIN record is gone still has a list of passkeys.
    put_passkey(&t, 1001, "example.com", 4);
    let (code, out, err) = go_firmware(&FakeHost::all_ok(), &t, &t.users, CHECK);
    assert_eq!((code, err.as_str()), (0, ""));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec![
            AT_STAKE,
            "  uid 1000 (anna)",
            ADVICE,
            PASSKEYS_AT_STAKE,
            "  uid 1000 (anna): bank.example, github.com",
            "  uid 1001 (ben): example.com",
            PASSKEY_ADVICE,
            UNLISTED
        ]
    );
    assert!(!out.contains("secret-account-name"));
}

#[test]
fn before_a_firmware_update_doctor_reports_a_passkey_list_it_cannot_trust() {
    let t = tree();
    put_passkey(&t, 1000, "github.com", 1);
    put_passkey(&t, 1001, "example.com", 2);
    let damaged = CredentialIndex::new(&t.users, t.uid).path(1000);
    fs::set_permissions(&damaged, fs::Permissions::from_mode(0o666)).unwrap();
    let (code, out, err) = go_firmware(&FakeHost::all_ok(), &t, &t.users, CHECK);
    assert_eq!(code, 1);
    assert!(out.contains(&format!("  uid 1000 (anna): {LIST_DAMAGED}\n")));
    assert!(out.contains("  uid 1001 (ben): example.com\n"));
    assert!(!out.contains("github.com") && !out.contains(NOTHING_AT_STAKE));
    assert!(err.contains(&damaged.display().to_string()), "{err}");
}

#[test]
fn before_a_firmware_update_doctor_prints_no_control_characters_from_a_website_name() {
    let t = tree();
    put_passkey(&t, 1000, r"a\u001b[2J\n\u202e.example", 1);
    let (_, out, _) = go_firmware(&FakeHost::all_ok(), &t, &t.users, CHECK);
    assert!(out.is_ascii() && !out.contains('\u{1b}'), "{out:?}");
    assert!(
        out.contains("  uid 1000 (anna): a\\u{1b}[2J\\n\\u{202e}.example\n"),
        "{out:?}"
    );
}
