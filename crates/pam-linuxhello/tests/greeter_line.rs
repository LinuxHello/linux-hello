//! The Linux Hello Greeter starts a new attempt when it sees the module's "not available" line
//! (`plasma/linuxhello-greeter/qml/greeter.js`, `MODULE_UNAVAILABLE`), so that a restarted Agent is
//! reached again. The greeter keeps its own copy of the sentence; this test keeps the two the same.

use std::path::Path;

use pam_linuxhello::client::UNAVAILABLE_LINE;

#[test]
fn the_greeter_knows_the_modules_unavailable_line() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../plasma/linuxhello-greeter/qml/greeter.js");
    let script = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let line = format!("var MODULE_UNAVAILABLE = \"{UNAVAILABLE_LINE}\";");
    assert!(script.contains(&line), "greeter.js does not hold: {line}");
}
