//! Opens one QML window and runs it until it ends: what the greeter, the passkey window and the setup
//! wizard have in common (ADR-0028; #745). Each program does its own checks first and decides what the
//! end of its window means.
//!
//! C4 container: `plasma` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl)).
#![forbid(unsafe_code)]

use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QString, QUrl};

/// Shows the window in the QML file `url` (`file:///…`), with the directories `imports` searched for QML
/// modules besides Qt's own. Returns the code the window ended with, 0 for a plain `Qt.quit()`.
///
/// A file that does not load ends the whole program with status 1, because Qt reports it only while the
/// window runs. `program` names it on standard error.
///
/// # Errors
///
/// A sentence for standard error when Qt itself does not start.
pub fn run(program: &'static str, url: &str, imports: &[String]) -> Result<i32, String> {
    let mut app = QGuiApplication::new();
    let mut engine = QQmlApplicationEngine::new();
    let (Some(app), Some(mut engine)) = (app.as_mut(), engine.as_mut()) else {
        return Err("Qt did not start".to_string());
    };
    for dir in imports {
        engine.as_mut().add_import_path(&QString::from(dir));
    }
    engine
        .as_mut()
        .on_object_creation_failed(move |_, url| {
            eprintln!("{program}: {url} did not load");
            std::process::exit(1);
        })
        .release();
    engine.load(&QUrl::from(url));
    Ok(app.exec())
}
