//! The PAM entry points (`src/entry.rs`, the crate's only hand-written `unsafe`) run inside a real
//! Linux-PAM: a small C application (`tests/pam_host/host.c`) loads the built module through a PAM
//! service file in a directory of the test's own, as `sudo` or a login screen would (#375).
//!
//! Only cases that end before the module reaches the system bus are run, so that a test never talks
//! to a real Agent on the machine that runs it: no context named, a user that does not exist, and
//! a person at another machine. In each the module must answer "unavailable" (`PAM_AUTHINFO_UNAVAIL`,
//! 9), never success, and must not crash the application. Needs a C compiler and the PAM headers
//! (`libpam0g-dev`), as CI installs them; without them the test fails and says why.

use std::path::{Path, PathBuf};
use std::process::Command;

/// `PAM_SUCCESS`.
const SUCCESS: i32 = 0;
/// `PAM_AUTHINFO_UNAVAIL`.
const UNAVAILABLE: i32 = 9;

/// The module, built by the cargo that runs this test into the same target directory: `cargo test`
/// builds only the Rust library, not the shared object PAM loads.
fn module() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let exe = std::env::current_exe().unwrap();
            let profile = exe.parent().and_then(Path::parent).unwrap();
            let target = profile.parent().unwrap();
            let mut build = Command::new(env!("CARGO"));
            build
                .args([
                    "build",
                    "--quiet",
                    "-p",
                    "pam-linuxhello",
                    "--lib",
                    "--target-dir",
                ])
                .arg(target)
                .current_dir(env!("CARGO_MANIFEST_DIR"));
            if profile.file_name().is_some_and(|name| name == "release") {
                build.arg("--release");
            }
            assert!(
                build.status().unwrap().success(),
                "the module does not build"
            );
            let module = profile.join("libpam_linuxhello.so");
            assert!(
                module.exists(),
                "the module is not built: {}",
                module.display()
            );
            module
        })
        .clone()
}

/// Compiles the host application into `dir`.
fn host(dir: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pam_host/host.c");
    let program = dir.join("host");
    let built = Command::new("cc")
        .arg(&source)
        .arg("-o")
        .arg(&program)
        .arg("-lpam")
        .status()
        .expect("a C compiler (cc) and the PAM headers (libpam0g-dev)");
    assert!(built.success(), "the host application does not compile");
    program
}

/// What the host printed: the messages the module sent, and the code.
struct Run {
    /// Every message, as "<style> <text>".
    messages: Vec<String>,
    /// The code of `pam_authenticate`.
    authenticate: i32,
}

/// Runs the module for `user` with the module arguments `args`, from `remote` when it is not "-".
fn run(args: &str, user: &str, remote: &str, conversation: bool) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("pam.d");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(
        config.join("linuxhello-test"),
        format!(
            "auth required {} {args}\naccount required pam_permit.so\n",
            module().display()
        ),
    )
    .unwrap();
    let out = Command::new(host(dir.path()))
        .arg(&config)
        .arg("linuxhello-test")
        .arg(user)
        .arg(remote)
        .arg(if conversation { "1" } else { "0" })
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "the host ended badly: {:?}\n{text}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let code = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or_else(|| panic!("no {name} in {text}"))
    };
    Run {
        messages: text
            .lines()
            .filter_map(|l| l.strip_prefix("message "))
            .map(str::to_string)
            .collect(),
        authenticate: code("authenticate "),
    }
}

/// The name of the user running the test, which exists.
fn me() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn without_a_context_the_module_is_unavailable_inside_pam() {
    for conversation in [true, false] {
        let run = run("", &me(), "-", conversation);
        assert_eq!(run.authenticate, UNAVAILABLE);
        assert!(run.messages.is_empty(), "{:?}", run.messages);
    }
    // An argument that only looks like a context, or names none of the four, is not one.
    for args in [
        "context",
        "contexts=login",
        "context=",
        "context=ssh",
        "debug x=y",
    ] {
        assert_eq!(
            run(args, &me(), "-", true).authenticate,
            UNAVAILABLE,
            "{args}"
        );
    }
}

#[test]
fn a_user_who_does_not_exist_is_unavailable_inside_pam() {
    for user in ["linuxhello-no-such-user", "", "a\u{e9}\u{301}b"] {
        let run = run("context=login", user, "-", true);
        assert_eq!(run.authenticate, UNAVAILABLE, "{user:?}");
        assert_ne!(run.authenticate, SUCCESS);
    }
}

#[test]
fn a_person_at_another_machine_is_unavailable_inside_pam() {
    for remote in ["192.0.2.7", "build.example.org"] {
        let run = run("context=login", &me(), remote, true);
        assert_eq!(run.authenticate, UNAVAILABLE, "{remote}");
        assert!(run.messages.is_empty(), "{:?}", run.messages);
    }
}
