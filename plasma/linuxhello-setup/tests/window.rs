//! The tests of the wizard's window, which is QML: `tests/tst_setup.qml`, run without a screen by
//! Qt's `qmltestrunner`. Started from here so that `cargo test -- --include-ignored`, which CI runs,
//! covers them. Stand-ins for the Agent Link plugin take the place of the real one.

// The crate's build script links cxx-qt-lib's start-up code into this test too, which needs the
// library.
use cxx_qt_lib as _;
use std::path::Path;
use std::process::Command;

/// The stand-ins for the plugin's objects: the tests say when the Agent is there and what it answers.
const LINK: &str = r#"import QtQuick
QtObject {
    readonly property string standIn: "link"
    property bool reachable: false
    function ping() {}
}
"#;
const SETTINGS: &str = r#"import QtQuick
QtObject {
    readonly property string standIn: "settings"
    property string answer: "null"
    property string pinJson: ""
    property string rulesJson: "null"
    property string pinResult: ""
    property string fingersJson: "null"
    property string fingerResult: ""
    property string fingerProgress: ""
    property string faceJson: "null"
    property string faceResult: ""
    function refresh() { pinJson = answer; }
}
"#;

#[test]
#[ignore = "needs Qt 6's qmltestrunner; run with `cargo test -- --ignored`"]
fn the_wizard_asks_for_the_pin_first_and_opens_only_when_it_should() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let imports = Path::new(env!("CARGO_TARGET_TMPDIR")).join("setup-qml");
    let module = imports.join("io/github/LinuxHello/AgentLink");
    std::fs::create_dir_all(&module).unwrap();
    std::fs::write(module.join("AgentLink.qml"), LINK).unwrap();
    std::fs::write(module.join("AgentSettings.qml"), SETTINGS).unwrap();
    std::fs::write(
        module.join("qmldir"),
        "module io.github.LinuxHello.AgentLink\nAgentLink 1.0 AgentLink.qml\nAgentSettings 1.0 AgentSettings.qml\n",
    )
    .unwrap();
    let runner = ["/usr/lib/qt6/bin/qmltestrunner", "/usr/bin/qmltestrunner6"]
        .into_iter()
        .find(|path| Path::new(path).exists())
        .expect("Qt 6's qmltestrunner (Ubuntu: qt6-declarative-dev-tools)");
    let ran = Command::new(runner)
        .env("QT_QPA_PLATFORM", "offscreen")
        .arg("-import")
        .arg(&imports)
        .arg("-input")
        .arg(here.join("tests/tst_setup.qml"))
        .output()
        .expect("qmltestrunner starts");
    let said = String::from_utf8_lossy(&ran.stdout) + String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{said}");
    // Without a screen Qt cannot pass a window's smallest size on, and says so; nothing else.
    let warned = said
        .lines()
        .any(|line| line.contains("QWARN") && !line.contains("propagateSizeHints()"));
    assert!(!warned, "{said}");
    assert!(said.contains(" 0 failed, 0 skipped"), "{said}");
}

/// The rule of ADR-0026: the window starts no program and opens nothing.
#[test]
fn the_window_starts_no_program() {
    let qml = Path::new(env!("CARGO_MANIFEST_DIR")).join("qml");
    let mut files = 0;
    for file in std::fs::read_dir(qml).unwrap() {
        let path = file.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        files += 1;
        for word in [
            "Process",
            "openUrlExternally",
            "XMLHttpRequest",
            "createQmlObject",
            "LocalStorage",
            "http:",
            "https:",
        ] {
            assert!(!text.contains(word), "{} names {word}", path.display());
        }
    }
    assert!(files >= 8, "the window's files were not found");
}
