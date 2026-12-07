//! Tests of the face helper on stand-ins for Howdy: shell scripts, over a socket pair that plays the
//! connection systemd passes.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::*;

/// A Howdy that runs `/bin/sh -c script <name>`; the name is `$0` in the script.
fn sh(script: &str) -> Howdy {
    Howdy::with_command("/bin/sh", vec!["-c".into(), script.into()], "/bin/sh")
}

/// The helper serving one connection in `role` on a thread; returns the Agent's end and the
/// helper's outcome.
fn helper_in(role: Role, howdy: Howdy) -> (UnixStream, JoinHandle<Outcome>) {
    let (agent, mut own) = UnixStream::pair().unwrap();
    let handle = std::thread::spawn(move || serve(&mut own, &howdy, role));
    (agent, handle)
}

/// The helper in the role `check`.
fn helper(howdy: Howdy) -> (UnixStream, JoinHandle<Outcome>) {
    helper_in(Role::Check, howdy)
}

/// What the helper in the role `check` answers to `sent`.
fn exchange(howdy: Howdy, sent: &[u8]) -> (Vec<u8>, Outcome) {
    exchange_in(Role::Check, howdy, sent)
}

/// What the helper in `role` answers to `sent`: the bytes it wrote before closing, and its outcome.
fn exchange_in(role: Role, howdy: Howdy, sent: &[u8]) -> (Vec<u8>, Outcome) {
    let (mut agent, handle) = helper_in(role, howdy);
    agent.write_all(sent).unwrap();
    let outcome = handle.join().unwrap();
    agent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut answer = Vec::new();
    let _ = agent.read_to_end(&mut answer);
    (answer, outcome)
}

#[test]
fn howdys_exit_code_is_the_one_byte_answer() {
    for code in [0_u8, 10, 11, 12, 1, 254] {
        let (answer, outcome) = exchange(sh(&format!("exit {code}")), b"check anna\n");
        assert_eq!(answer, [code], "exit {code}");
        assert_eq!(outcome, Outcome::Answered(code));
    }
}

#[test]
fn a_howdy_ended_by_a_signal_or_that_cannot_start_is_not_run() {
    let (answer, _) = exchange(sh("kill -9 $$"), b"check anna\n");
    assert_eq!(answer, [NOT_RUN]);
    let missing = Howdy::with_command("/nonexistent/python3", vec![], "/bin/sh");
    assert_eq!(exchange(missing, b"check anna\n").0, [NOT_RUN]);
    // And when Howdy is not installed, nothing is started.
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let absent = Howdy::with_command(
        "/bin/sh",
        vec!["-c".into(), format!("touch {}", marker.display())],
        dir.path().join("compare.py"),
    );
    assert_eq!(exchange(absent, b"check anna\n").0, [NOT_RUN]);
    assert!(!marker.exists());
}

#[test]
fn howdy_is_asked_about_the_name_sent_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("seen");
    // Records its name, its environment and whether standard input is empty.
    let script = format!(
        "{{ echo \"name=$0\"; env; test -z \"$(cat)\" && echo stdin-empty; pwd; }} > {}",
        out.display()
    );
    assert_eq!(exchange(sh(&script), b"check anna\n").0, [0]);
    let seen = std::fs::read_to_string(&out).unwrap();
    assert!(seen.contains("name=anna\n"), "{seen}");
    assert!(seen.contains("stdin-empty"), "{seen}");
    assert!(seen.contains("PATH=/usr/bin:/bin"), "{seen}");
    assert!(seen.ends_with("/\n"), "the working directory is /: {seen}");
    // Howdy's cli.py refuses to run without SUDO_USER, so it is set, to the name asked about.
    assert!(seen.lines().any(|l| l == "SUDO_USER=anna"), "{seen}");
    for variable in ["HOME=", "USER=", "PYTHONPATH=", "LD_PRELOAD="] {
        assert!(
            !seen.lines().any(|l| l.starts_with(variable)),
            "{variable} reached Howdy: {seen}"
        );
    }
}

#[test]
fn the_real_commands_are_python_without_environment_or_user_packages_running_howdys_scripts() {
    let howdy = Howdy::installed();
    let python = std::path::Path::new("/usr/bin/python3");
    assert_eq!(howdy.check.program, python);
    assert_eq!(
        howdy.check.arguments,
        ["-E", "-s", "/lib/security/howdy/compare.py"]
    );
    assert_eq!(howdy.add.program, python);
    assert_eq!(
        howdy.add.arguments,
        ["-E", "-s", "/lib/security/howdy/cli.py", "add", "-y", "-U"]
    );
    // Which of the two folders depends on the Howdy installed here
    // (`howdys_models_are_kept_next_to_its_settings`).
    assert!(
        [MODELS, MODELS_HOWDY_3]
            .iter()
            .any(|m| howdy.models == std::path::Path::new(m)),
        "{:?}",
        howdy.models
    );
    assert_eq!(howdy.model_of("anna"), howdy.models.join("anna.dat"));
    assert_eq!(howdy.presence, std::path::Path::new(COMPARE_SCRIPT));
}

#[test]
fn only_an_account_name_is_accepted() {
    for name in [
        "anna",
        "_x",
        "a",
        "user-1",
        "b.c",
        "host$",
        &"a".repeat(MAX_NAME),
    ] {
        assert!(valid_name(name.as_bytes()), "{name:?}");
    }
    for name in [
        "",
        "$",
        "-anna",
        "--help",
        "1anna",
        "Anna",
        "an na",
        "../root",
        "a/b",
        "anna\0",
        "an\tna",
        "a$b",
        "a$$",
        "ä",
        &"a".repeat(MAX_NAME + 1),
    ] {
        assert!(!valid_name(name.as_bytes()), "{name:?}");
    }
}

#[test]
fn a_name_that_is_not_one_runs_nothing_and_gets_no_answer() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let script = format!("touch {}", marker.display());
    for sent in [
        &b"check --help\n"[..],
        b"check ../root\n",
        b"check anna",
        b"check  anna\n",
        b"check\n",
        b"anna\n",
        b"",
        b"\n",
        &[b'a'; MAX_LINE + 1],
    ] {
        let (answer, outcome) = exchange(sh(&script), sent);
        assert_eq!(outcome, Outcome::Refused, "{sent:?}");
        assert!(answer.is_empty(), "{sent:?}");
    }
    assert!(!marker.exists(), "Howdy ran for a name that is not one");
}

#[test]
fn a_name_that_does_not_come_in_time_is_refused() {
    let (agent, handle) = helper(sh("exit 0"));
    let started = Instant::now();
    assert_eq!(handle.join().unwrap(), Outcome::Refused);
    let waited = started.elapsed();
    assert!(
        waited >= NAME_LIMIT - Duration::from_millis(100),
        "{waited:?}"
    );
    assert!(waited < NAME_LIMIT + Duration::from_secs(1), "{waited:?}");
    drop(agent);
}

/// A Howdy that touches `marker` every 50 ms for as long as it lives.
fn long_running(marker: &std::path::Path) -> Howdy {
    sh(&format!(
        "while true; do touch {}; sleep 0.05; done",
        marker.display()
    ))
}

#[test]
fn when_the_agent_hangs_up_howdy_is_ended_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("still-running");
    let (mut agent, handle) = helper(long_running(&marker));
    agent.write_all(b"check anna\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(marker.exists(), "Howdy was running");
    let started = Instant::now();
    drop(agent);
    assert_eq!(handle.join().unwrap(), Outcome::AgentLeft);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    // Howdy is gone: the marker stops being touched.
    std::fs::remove_file(&marker).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(!marker.exists(), "Howdy still ran after the Agent left");
}

#[test]
fn bytes_after_the_name_end_howdy_too() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("still-running");
    let (mut agent, handle) = helper(long_running(&marker));
    agent.write_all(b"check anna\n").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    agent.write_all(b"check bob\n").unwrap();
    assert_eq!(handle.join().unwrap(), Outcome::AgentLeft);
    std::fs::remove_file(&marker).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !marker.exists(),
        "Howdy still ran after the protocol was broken"
    );
}

#[test]
fn a_verb_of_the_other_role_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let script = format!("touch {}", marker.display());
    for (role, sent) in [
        (Role::Check, &b"add anna\n"[..]),
        (Role::Check, b"clear anna\n"),
        (Role::Enrol, b"check anna\n"),
        (Role::Enrol, b"has anna\n"),
        (Role::Check, b"remove anna\n"),
        (Role::Enrol, b"ADD anna\n"),
    ] {
        let model = dir.path().join("models/anna.dat");
        std::fs::create_dir_all(model.parent().unwrap()).unwrap();
        std::fs::write(&model, b"[1]").unwrap();
        let howdy = sh(&script).with_models(dir.path().join("models"));
        let (answer, outcome) = exchange_in(role, howdy, sent);
        assert_eq!(outcome, Outcome::Refused, "{role:?} {sent:?}");
        assert!(answer.is_empty(), "{sent:?}");
        assert!(
            model.exists(),
            "a refused request removed the model: {sent:?}"
        );
    }
    assert!(
        !marker.exists(),
        "Howdy ran for a request of the other role"
    );
}

#[test]
fn has_says_whether_the_user_has_a_model_file() {
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    let has = |name: &str| {
        let howdy = sh("exit 0").with_models(&models);
        exchange(howdy, format!("has {name}\n").as_bytes()).0
    };
    assert_eq!(has("anna"), [NO_MODEL]);
    std::fs::write(models.join("anna.dat"), b"").unwrap();
    assert_eq!(has("anna"), [NO_MODEL], "an empty file holds no model");
    std::fs::write(models.join("anna.dat"), b"[{\"id\": 0}]").unwrap();
    assert_eq!(has("anna"), [DONE]);
    assert_eq!(has("bob"), [NO_MODEL], "only the named user's file counts");
}

#[test]
fn clearing_deletes_only_that_users_models() {
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    std::fs::write(models.join("anna.dat"), b"[1]").unwrap();
    std::fs::write(models.join("bob.dat"), b"[2]").unwrap();
    let howdy = sh("exit 1").with_models(&models);
    assert_eq!(
        exchange_in(Role::Enrol, howdy, b"clear anna\n"),
        (vec![DONE], Outcome::Answered(DONE))
    );
    assert!(!models.join("anna.dat").exists());
    assert!(models.join("bob.dat").exists());
}

#[test]
fn clearing_twice_is_done_twice() {
    let dir = tempfile::tempdir().unwrap();
    let howdy = || sh("exit 1").with_models(dir.path().join("models"));
    assert_eq!(exchange_in(Role::Enrol, howdy(), b"clear anna\n").0, [DONE]);
    assert_eq!(exchange_in(Role::Enrol, howdy(), b"clear anna\n").0, [DONE]);
}

#[test]
fn without_howdy_nothing_is_read_or_removed() {
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    std::fs::create_dir(&models).unwrap();
    std::fs::write(models.join("anna.dat"), b"[1]").unwrap();
    let absent = || {
        Howdy::with_command("/bin/sh", vec![], dir.path().join("compare.py")).with_models(&models)
    };
    assert_eq!(exchange(absent(), b"has anna\n").0, [NOT_RUN]);
    assert_eq!(
        exchange_in(Role::Enrol, absent(), b"clear anna\n").0,
        [NOT_RUN]
    );
    assert_eq!(
        exchange_in(Role::Enrol, absent(), b"add anna\n").0,
        [NOT_RUN]
    );
    assert!(models.join("anna.dat").exists());
}

/// What the helper answers to `add anna` when Howdy prints `printed` and exits with `code`.
fn recording(printed: &str, code: u8) -> Vec<u8> {
    let script = format!("printf '%s\\n' '{printed}'; exit {code}");
    exchange_in(Role::Enrol, sh(&script), b"add anna\n").0
}

#[test]
fn a_recording_answers_done_when_howdy_succeeds() {
    assert_eq!(recording("Scan complete", 0), [DONE]);
}

#[test]
fn a_recording_without_a_face_says_so() {
    // The texts of Howdy 2.6.1's cli/add.py.
    assert_eq!(recording("No face detected, aborting", 1), [NO_FACE]);
    assert_eq!(recording("Multiple faces detected, aborting", 1), [NO_FACE]);
}

#[test]
fn a_recording_in_the_dark_says_so() {
    assert_eq!(
        recording(
            "All frames were too dark, please check dark_threshold in config",
            1
        ),
        [TOO_DARK]
    );
    assert_eq!(
        recording("Camera saw only black frames - is IR emitter working?", 1),
        [TOO_DARK]
    );
}

#[test]
fn a_recording_that_fails_otherwise_is_failed() {
    assert_eq!(recording("Please run this command as root", 1), [FAILED]);
    assert_eq!(recording("", 3), [FAILED]);
    let (answer, _) = exchange_in(Role::Enrol, sh("kill -9 $$"), b"add anna\n");
    assert_eq!(answer, [NOT_RUN]);
}

#[test]
fn howdy_is_asked_to_record_for_the_name_sent() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("seen");
    let script = format!("echo \"name=$0 sudo=$SUDO_USER\" > {}", out.display());
    assert_eq!(
        exchange_in(Role::Enrol, sh(&script), b"add anna\n").0,
        [DONE]
    );
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "name=anna sudo=anna\n"
    );
}

#[test]
fn a_recording_that_prints_a_lot_does_not_block() {
    let started = Instant::now();
    let script = "head -c 300000 /dev/zero | tr '\\0' x; echo; echo 'No face detected'; exit 1";
    let (answer, _) = exchange_in(Role::Enrol, sh(script), b"add anna\n");
    assert_eq!(
        answer,
        [NO_FACE],
        "the end of the output, with the reason, is kept"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

/// The formats of an ordinary webcam: YUYV and MJPG.
fn colour(_: &std::path::Path) -> std::io::Result<Vec<u32>> {
    Ok(vec![
        u32::from_le_bytes(*b"YUYV"),
        u32::from_le_bytes(*b"MJPG"),
    ])
}

/// The formats of an infrared camera: GREY.
fn grey(_: &std::path::Path) -> std::io::Result<Vec<u32>> {
    Ok(vec![u32::from_le_bytes(*b"GREY")])
}

/// A camera that cannot be asked.
fn unreachable(_: &std::path::Path) -> std::io::Result<Vec<u32>> {
    Err(std::io::ErrorKind::NotFound.into())
}

/// A Howdy in `dir` that touches `ran` when it runs, whose settings name `/dev/video2`, and whose
/// camera is asked with `formats_of`.
fn howdy_with_camera(dir: &std::path::Path, formats_of: FormatsOf) -> (Howdy, std::path::PathBuf) {
    let presence = dir.join("compare.py");
    std::fs::write(&presence, "").unwrap();
    std::fs::write(
        dir.join("config.ini"),
        "[core]\nno_confirmation = true\n\n[video]\ncertainty = 3.5\ndevice_path = /dev/video2\n",
    )
    .unwrap();
    let ran = dir.join("ran");
    let howdy = Howdy::with_command(
        "/bin/sh",
        vec!["-c".into(), format!("touch {}", ran.display())],
        presence,
    )
    .with_formats(formats_of);
    (howdy, ran)
}

#[test]
fn only_a_camera_with_a_greyscale_format_is_infrared() {
    let code = |four: &[u8; 4]| u32::from_le_bytes(*four);
    assert!(is_infrared(&[code(b"GREY")]));
    assert!(is_infrared(&[code(b"YUYV"), code(b"Y16 ")]));
    assert!(is_infrared(&[code(b"Y8I ")]));
    assert!(!is_infrared(&[code(b"YUYV"), code(b"MJPG")]));
    assert!(
        !is_infrared(&[code(b"Y41P")]),
        "a YUV format, not greyscale"
    );
    assert!(!is_infrared(&[]));
}

#[test]
fn howdys_camera_is_read_from_its_settings() {
    let path = |text: &str| device_path(text);
    assert_eq!(
        path("[video]\ndevice_path = /dev/video2\n"),
        Some(std::path::PathBuf::from("/dev/video2"))
    );
    assert_eq!(
        path("[core]\ndevice_path = /dev/video9\n[video]\n  device_path=/dev/v4l/by-path/x  \n"),
        Some(std::path::PathBuf::from("/dev/v4l/by-path/x")),
        "only the [video] section counts"
    );
    for text in [
        "",
        "[video]\ndevice_path = none\n",
        "[video]\ndevice_path =\n",
        "[video]\ndevice_path = video2\n",
        "[core]\ndevice_path = /dev/video2\n",
    ] {
        assert_eq!(path(text), None, "{text:?}");
    }
}

#[test]
fn face_is_refused_when_the_camera_is_not_infrared() {
    for (role, line) in [
        (Role::Check, &b"check anna ir\n"[..]),
        (Role::Enrol, b"add anna ir\n"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (howdy, ran) = howdy_with_camera(dir.path(), colour);
        let (answer, _) = exchange_in(role, howdy, line);
        assert_eq!(answer, [NOT_INFRARED], "{line:?}");
        assert!(!ran.exists(), "Howdy ran with an ordinary camera: {line:?}");
    }
}

#[test]
fn an_infrared_camera_runs_howdy() {
    for (role, line) in [
        (Role::Check, &b"check anna ir\n"[..]),
        (Role::Enrol, b"add anna ir\n"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (howdy, ran) = howdy_with_camera(dir.path(), grey);
        assert_eq!(exchange_in(role, howdy, line).0, [DONE], "{line:?}");
        assert!(ran.exists(), "{line:?}");
    }
}

#[test]
fn a_camera_that_cannot_be_asked_is_not_run() {
    let dir = tempfile::tempdir().unwrap();
    let (howdy, ran) = howdy_with_camera(dir.path(), unreachable);
    assert_eq!(exchange(howdy, b"check anna ir\n").0, [NOT_RUN]);
    assert!(!ran.exists());
    // And when the settings name no camera.
    let dir = tempfile::tempdir().unwrap();
    let (howdy, ran) = howdy_with_camera(dir.path(), grey);
    std::fs::write(
        dir.path().join("config.ini"),
        "[video]\ndevice_path = none\n",
    )
    .unwrap();
    assert_eq!(exchange(howdy, b"check anna ir\n").0, [NOT_RUN]);
    assert!(!ran.exists());
}

#[test]
fn without_ir_the_camera_is_not_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (howdy, ran) = howdy_with_camera(dir.path(), unreachable);
    assert_eq!(exchange(howdy, b"check anna\n").0, [DONE]);
    assert!(ran.exists());
}

#[test]
fn ir_is_only_for_check_and_add() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("models")).unwrap();
    for (role, line) in [
        (Role::Check, &b"has anna ir\n"[..]),
        (Role::Enrol, b"clear anna ir\n"),
    ] {
        let (howdy, _) = howdy_with_camera(dir.path(), grey);
        assert_eq!(
            exchange_in(role, howdy, line).1,
            Outcome::Refused,
            "{line:?}"
        );
    }
    let (howdy, _) = howdy_with_camera(dir.path(), grey);
    assert_eq!(exchange(howdy, b"check anna IR\n").1, Outcome::Refused);
}

#[test]
fn howdys_models_are_kept_next_to_its_settings() {
    let dir = tempfile::tempdir().unwrap();
    let howdy_2 = dir.path().join("lib/security/howdy");
    let howdy_3 = dir.path().join("etc/howdy");
    std::fs::create_dir_all(&howdy_2).unwrap();
    std::fs::create_dir_all(&howdy_3).unwrap();
    let configs = [howdy_2.join("config.ini"), howdy_3.join("config.ini")];
    let fallback = std::path::Path::new("/fallback/models");
    // Neither installed: Howdy 2's folder, where the stand-ins of the CI checks keep theirs.
    assert_eq!(models_beside(&configs, fallback), fallback);
    // Howdy 3 keeps its settings, and its face models, in /etc/howdy.
    std::fs::write(&configs[1], "[video]\n").unwrap();
    assert_eq!(models_beside(&configs, fallback), howdy_3.join("models"));
    // Howdy 2 keeps both next to its scripts; its settings are looked for first, as for the camera.
    std::fs::write(&configs[0], "[video]\n").unwrap();
    assert_eq!(models_beside(&configs, fallback), howdy_2.join("models"));
    // A folder of that name is not a settings file.
    std::fs::remove_file(&configs[0]).unwrap();
    std::fs::create_dir(&configs[0]).unwrap();
    assert_eq!(models_beside(&configs, fallback), howdy_3.join("models"));
}
