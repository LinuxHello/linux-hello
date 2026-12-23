//! The cxx-qt bridge declarations of the `AgentLink`, `AgentSettings`, `PasskeyRequest` and `Greetd` QML objects, and nothing else. cxx-qt's macro
//! expands it into `unsafe` glue between Rust and C++ inside this crate, so this is the one module
//! of the crate allowed `unsafe` code (ADR-0028; listed in `scripts/ci/unsafe-allowlist.txt`).
//! The Rust behind the objects is in `link`, `settings`, `passkey` and `greeter`, under `deny(unsafe_code)`.
#![allow(unsafe_code)]

// cxx-qt wants the Rust type directly beside the bridge (`super::T`); it is defined in `link`.
pub use crate::greeter::GreetdRust;
pub use crate::link::AgentLinkRust;
pub use crate::passkey::PasskeyRequestRust;
pub use crate::settings::AgentSettingsRust;

/// The QML side of the Agent Link and of the greeter's link to greetd.
#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        /// Qt's string.
        type QString = cxx_qt_lib::QString;
    }

    // QML names in camelCase (`stateJson`, `stateJsonChanged`), as Qt's own types use.
    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, state_json)]
        #[qproperty(bool, reachable)]
        type AgentLink = super::AgentLinkRust;

        #[qinvokable]
        fn ping(self: Pin<&mut AgentLink>);

        #[qinvokable]
        fn watch(self: Pin<&mut AgentLink>);

        #[qinvokable]
        fn follow(self: Pin<&mut AgentLink>, prompt_id: &QString);
    }

    impl cxx_qt::Threading for AgentLink {}

    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, status_json)]
        #[qproperty(QString, pin_json)]
        #[qproperty(QString, rules_json)]
        #[qproperty(QString, policy_json)]
        #[qproperty(QString, user_policy)]
        #[qproperty(QString, error)]
        #[qproperty(QString, pin_result)]
        #[qproperty(QString, face_json)]
        #[qproperty(QString, face_result)]
        #[qproperty(QString, fingers_json)]
        #[qproperty(QString, websites_json)]
        #[qproperty(QString, finger_result)]
        #[qproperty(QString, finger_progress)]
        #[qproperty(QString, reset_result)]
        #[qproperty(QString, policy_result)]
        #[qproperty(QString, passkey_file_json)]
        #[qproperty(QString, passkey_file_result)]
        type AgentSettings = super::AgentSettingsRust;

        #[qinvokable]
        fn refresh(self: Pin<&mut AgentSettings>);

        #[qinvokable]
        fn set_user_policy_text(self: Pin<&mut AgentSettings>, text: &QString, pin: &QString);

        #[qinvokable]
        fn set_pin(self: Pin<&mut AgentSettings>, new_pin: &QString);

        #[qinvokable]
        fn change_pin(self: Pin<&mut AgentSettings>, current_pin: &QString, new_pin: &QString);

        #[qinvokable]
        fn set_passkey_file(self: Pin<&mut AgentSettings>, pin: &QString, password: &QString);

        #[qinvokable]
        fn enrol_face(self: Pin<&mut AgentSettings>, pin: &QString);

        #[qinvokable]
        fn test_face(self: Pin<&mut AgentSettings>);

        #[qinvokable]
        fn delete_face(self: Pin<&mut AgentSettings>);

        #[qinvokable]
        fn enrol_finger(self: Pin<&mut AgentSettings>, finger: &QString, pin: &QString);

        #[qinvokable]
        fn delete_finger(self: Pin<&mut AgentSettings>, finger: &QString);

        #[qinvokable]
        fn reset(self: Pin<&mut AgentSettings>);
    }

    impl cxx_qt::Threading for AgentSettings {}

    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, website)]
        #[qproperty(QString, phase)]
        #[qproperty(bool, fingerprint)]
        #[qproperty(bool, pin)]
        #[qproperty(QString, accounts_json)]
        #[qproperty(i32, chosen)]
        #[qproperty(bool, second_passkey)]
        type PasskeyRequest = super::PasskeyRequestRust;

        #[qinvokable]
        fn load(self: Pin<&mut PasskeyRequest>);

        #[qinvokable]
        fn choose(self: Pin<&mut PasskeyRequest>, account: i32);

        #[qinvokable]
        fn ask_methods(self: Pin<&mut PasskeyRequest>);

        #[qinvokable]
        fn refuse(self: Pin<&mut PasskeyRequest>);

        #[qinvokable]
        fn send_pin(self: Pin<&mut PasskeyRequest>, pin: &QString);
    }

    impl cxx_qt::Threading for PasskeyRequest {}

    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, phase)]
        #[qproperty(QString, question)]
        #[qproperty(bool, secret)]
        #[qproperty(QString, lines_json)]
        #[qproperty(QString, desktops_json)]
        #[qproperty(QString, people_json)]
        type Greetd = super::GreetdRust;

        #[qinvokable]
        fn load(self: Pin<&mut Greetd>);

        #[qinvokable]
        fn begin(self: Pin<&mut Greetd>, account: &QString);

        #[qinvokable]
        fn answer(self: Pin<&mut Greetd>, text: &QString);

        #[qinvokable]
        fn start(self: Pin<&mut Greetd>, index: i32);

        #[qinvokable]
        fn cancel(self: Pin<&mut Greetd>);
    }

    impl cxx_qt::Threading for Greetd {}
}
