//! Runs the built program as a person could, outside its unit and without its AppArmor profile.

// The crate's build script links cxx-qt-lib's start-up code into this test too, which needs the
// library.
use cxx_qt_lib as _;
use std::process::Command;

#[test]
fn the_prompt_refuses_to_run_unconfined() {
    let ran = Command::new(env!("CARGO_BIN_EXE_linuxhello-prompt"))
        // No display: a program that got past its check would fail with another message.
        .env("QT_QPA_PLATFORM", "offscreen")
        .output()
        .expect("the program starts");
    assert_eq!(ran.status.code(), Some(1));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(said.contains("refusing to start"), "{said}");
}
