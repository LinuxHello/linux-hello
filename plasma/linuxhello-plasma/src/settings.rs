//! The Rust behind the `AgentSettings` QML object, through which Linux Hello's page in System
//! Settings reads and changes the caller's own settings (#322, ADR-0027).
//!
//! `refresh()` reads the conditions (`GetStatus`), the PIN's state (`GetPinState`), the PIN rules
//! (`GetPinRules`), the policy in force with what the administrator manages (`GetEffectivePolicy`)
//! and the user's own layer (`GetUserPolicy`), and hands each to QML as JSON. `setUserPolicy(text)`
//! writes the user's layer (`SetUserPolicy`); the Agent refuses what the administrator forbids, the
//! page only shows it. `setPin(new)` and `changePin(current, new)` run a PIN change as
//! `linuxhello-ctl pin` does: `OpenPrompt`, `Subscribe`, `SetPin` or `ChangePin`, then for each PIN
//! `ExpectPin` and the PIN itself on the Agent's PIN socket, never on the bus (ADR-0021,
//! `a_pin_goes_only_over_the_pin_socket_and_never_on_the_bus`), then the prompt's `Result`.
//!
//! Every call runs on a thread of its own and hands its answer to Qt's thread; the page never waits
//! on the bus. It starts no program (ADR-0026).
//!
//! C4 component: `agentLink` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use core::pin::Pin;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cxx_qt::Threading;
use cxx_qt_lib::QString;
use futures_lite::StreamExt;
use linuxhello_dbus::{PromptId, AGENT_BUS_NAME, AGENT_INTERFACE, AGENT_OBJECT_PATH};
use serde_json::json;
use zbus::message::Type;
use zbus::{Connection, MatchRule, Message, MessageStream};
use zeroize::Zeroizing;

use crate::bridge::qobject::AgentSettings;

/// The Agent's PIN socket (the same path as the Agent's and `linuxhello-ctl`'s).
const PIN_SOCKET: &str = "/run/linuxhello/pin.sock";

/// The reply byte of the PIN socket for an accepted PIN.
const REPLY_ACCEPTED: u8 = 0;

/// How long a PIN change may take before the page says the Agent gave no answer.
const OUTCOME_WAIT: Duration = Duration::from_secs(60);

/// The prefix of the Agent's error names; the page sees the rest (`Denied`, `Unavailable`, …).
const ERROR_PREFIX: &str = "io.github.LinuxHello.Error.";

/// The Rust side of `AgentSettings`: what the page shows, as the last answers of the Agent.
#[derive(Default)]
pub struct AgentSettingsRust {
    /// The conditions, `[[code, severity, sentence], …]`, or `null` when they could not be read.
    pub(crate) status_json: QString,
    /// `{"set": bool, "changedAt": seconds}`, or `null`.
    pub(crate) pin_json: QString,
    /// `{"min", "max", "required": […], "disallowed": […]}`, or `null`.
    pub(crate) rules_json: QString,
    /// `{"toml": text, "managed": [paths]}` of the policy in force, or `null`.
    pub(crate) policy_json: QString,
    /// The user's own layer as TOML text.
    pub(crate) user_policy: QString,
    /// The name of the last error (`Denied`, `Unavailable`, `InvalidPolicy`, …), or empty.
    pub(crate) error: QString,
    /// The last PIN change: empty, `running`, `success`, or why it failed.
    pub(crate) pin_result: QString,
}

/// What `refresh` read, as JSON texts for QML, and the first error met.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    /// See [`AgentSettingsRust::status_json`].
    pub(crate) status: String,
    /// See [`AgentSettingsRust::pin_json`].
    pub(crate) pin: String,
    /// See [`AgentSettingsRust::rules_json`].
    pub(crate) rules: String,
    /// See [`AgentSettingsRust::policy_json`].
    pub(crate) policy: String,
    /// See [`AgentSettingsRust::user_policy`].
    pub(crate) user_policy: String,
    /// The name of the first error, or empty.
    pub(crate) error: String,
}

/// The error name of a failed call: the Agent's name without its prefix, `Unavailable` for a bus
/// that failed in any other way (`a_refused_call_is_shown_as_its_error_name`).
pub(crate) fn error_name(error: &zbus::Error) -> String {
    match error {
        zbus::Error::MethodError(name, _, _) => name
            .as_str()
            .strip_prefix(ERROR_PREFIX)
            .unwrap_or("Unavailable")
            .to_string(),
        _ => "Unavailable".to_string(),
    }
}

/// Calls `member` of the Agent with `body`.
async fn call<B>(connection: &Connection, member: &str, body: &B) -> zbus::Result<Message>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
{
    connection
        .call_method(
            Some(AGENT_BUS_NAME),
            AGENT_OBJECT_PATH,
            Some(AGENT_INTERFACE),
            member,
            body,
        )
        .await
}

/// Reads everything the page shows. Each value that could not be read is `null` (or empty text),
/// and the first error is named; one refusal does not hide the others.
pub(crate) async fn read_all(connection: &Connection) -> Snapshot {
    let mut snapshot = Snapshot::default();
    let note = |error: &zbus::Error, snapshot: &mut Snapshot| {
        if snapshot.error.is_empty() {
            snapshot.error = error_name(error);
        }
    };
    snapshot.status = match read::<Vec<(String, String, String)>>(connection, "GetStatus").await {
        Ok(list) => json!(list
            .into_iter()
            .map(|(code, severity, sentence)| vec![code, severity, sentence])
            .collect::<Vec<_>>())
        .to_string(),
        Err(e) => {
            note(&e, &mut snapshot);
            "null".to_string()
        }
    };
    snapshot.pin = match read::<(bool, u64)>(connection, "GetPinState").await {
        Ok((set, changed_at)) => json!({"set": set, "changedAt": changed_at}).to_string(),
        Err(e) => {
            note(&e, &mut snapshot);
            "null".to_string()
        }
    };
    snapshot.rules =
        match read::<(u32, u32, Vec<String>, Vec<String>)>(connection, "GetPinRules").await {
            Ok((min, max, required, disallowed)) => {
                json!({"min": min, "max": max, "required": required, "disallowed": disallowed})
                    .to_string()
            }
            Err(e) => {
                note(&e, &mut snapshot);
                "null".to_string()
            }
        };
    snapshot.policy = match read::<(String, Vec<String>)>(connection, "GetEffectivePolicy").await {
        Ok((toml, managed)) => json!({"toml": toml, "managed": managed}).to_string(),
        Err(e) => {
            note(&e, &mut snapshot);
            "null".to_string()
        }
    };
    snapshot.user_policy = match read::<String>(connection, "GetUserPolicy").await {
        Ok(text) => text,
        Err(e) => {
            note(&e, &mut snapshot);
            String::new()
        }
    };
    snapshot
}

/// Calls `member` with no argument and reads its answer as `T`.
async fn read<T>(connection: &Connection, member: &str) -> zbus::Result<T>
where
    T: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
{
    let reply = call(connection, member, &()).await?;
    reply.body().deserialize::<T>()
}

/// Writes the user's own policy layer. `text` goes to the Agent unchanged
/// (`set_user_policy_sends_the_toml_unchanged`).
///
/// # Errors
///
/// The Agent's error name, such as `InvalidPolicy` or `Denied`.
pub(crate) async fn write_policy(connection: &Connection, text: &str) -> Result<(), String> {
    call(connection, "SetUserPolicy", &(text,))
        .await
        .map(|_| ())
        .map_err(|e| error_name(&e))
}

/// Sends one PIN on the PIN socket: two bytes of length, the PIN, and the Agent's reply byte.
fn send_pin(socket: &Path, pin: &[u8]) -> Result<bool, String> {
    let length = u16::try_from(pin.len()).map_err(|_| "TooLong".to_string())?;
    let mut stream = UnixStream::connect(socket).map_err(|_| "Unavailable".to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| "Unavailable".to_string())?;
    let mut frame = Zeroizing::new(length.to_be_bytes().to_vec());
    frame.extend_from_slice(pin);
    stream
        .write_all(&frame)
        .and_then(|()| stream.shutdown(std::net::Shutdown::Write))
        .map_err(|_| "Unavailable".to_string())?;
    let mut reply = [1_u8; 1];
    stream
        .read_exact(&mut reply)
        .map_err(|_| "Unavailable".to_string())?;
    Ok(reply[0] == REPLY_ACCEPTED)
}

/// Sets (`current` is `None`) or changes the caller's PIN, as `linuxhello-ctl pin` does. Returns
/// `Ok(())` for the prompt's `success`; otherwise the Agent's error name, or the prompt's result and
/// reason (`failure: not-recognised` for a wrong current PIN, for example). The prompt is closed in
/// every case.
///
/// # Errors
///
/// As described; never a PIN or anything derived from one.
pub(crate) async fn pin_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    current: Option<Zeroizing<Vec<u8>>>,
    new: Zeroizing<Vec<u8>>,
) -> Result<(), String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let session = format!("{}-{nanos}", std::process::id());
    let prompt = PromptId::derive("linuxhello-settings", "pin", &session);
    let id = prompt.as_str();
    let change = current.is_some();
    // Listen before anything starts, so that the outcome cannot be missed.
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(AGENT_INTERFACE)
        .member("Result")
        .build()
        .map_err(|_| "Unavailable".to_string())?;
    let mut heard = MessageStream::for_match_rule(rule, connection, None)
        .await
        .map_err(|e| error_name(&e))?;
    call(connection, "OpenPrompt", &(id, i64::from(uid)))
        .await
        .map_err(|e| error_name(&e))?;
    let outcome = async {
        call(connection, "Subscribe", &(id,))
            .await
            .map_err(|e| error_name(&e))?;
        call(
            connection,
            if change { "ChangePin" } else { "SetPin" },
            &(id,),
        )
        .await
        .map_err(|e| error_name(&e))?;
        for pin in current.iter().chain(std::iter::once(&new)) {
            call(connection, "ExpectPin", &(id,))
                .await
                .map_err(|e| error_name(&e))?;
            if !send_pin(socket, pin)? {
                return Err("Refused".to_string());
            }
        }
        let waiting = async {
            while let Some(Ok(message)) = heard.next().await {
                if let Ok((prompt, result, reason, _seconds)) =
                    message
                        .body()
                        .deserialize::<(String, String, String, u32)>()
                {
                    if prompt == id {
                        return Some((result, reason));
                    }
                }
            }
            None
        };
        let timeout = async {
            async_io::Timer::after(OUTCOME_WAIT).await;
            None
        };
        match futures_lite::future::or(waiting, timeout).await {
            Some((result, _)) if result == "success" => Ok(()),
            Some((result, reason)) => Err(format!("{result}: {reason}")),
            None => Err("NoAnswer".to_string()),
        }
    }
    .await;
    let _ = call(connection, "ClosePrompt", &(id,)).await;
    outcome
}

/// The uid of this process, the subject of a PIN change.
fn my_uid() -> u32 {
    std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata("/proc/self").unwrap_or_else(|_| std::fs::metadata("/").expect("/")),
    )
}

impl AgentSettings {
    /// Reads everything the page shows, on a thread of its own.
    pub fn refresh(self: Pin<&mut Self>) {
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let snapshot = futures_lite::future::block_on(async {
                match Connection::system().await {
                    Ok(connection) => read_all(&connection).await,
                    Err(_) => Snapshot {
                        status: "null".into(),
                        pin: "null".into(),
                        rules: "null".into(),
                        policy: "null".into(),
                        user_policy: String::new(),
                        error: "Unavailable".into(),
                    },
                }
            });
            let _ = qt.queue(move |mut object| {
                object
                    .as_mut()
                    .set_status_json(QString::from(&snapshot.status));
                object.as_mut().set_pin_json(QString::from(&snapshot.pin));
                object
                    .as_mut()
                    .set_rules_json(QString::from(&snapshot.rules));
                object
                    .as_mut()
                    .set_policy_json(QString::from(&snapshot.policy));
                object
                    .as_mut()
                    .set_user_policy(QString::from(&snapshot.user_policy));
                object.as_mut().set_error(QString::from(&snapshot.error));
            });
        });
    }

    /// Writes the user's own policy layer, then reads everything again.
    pub fn set_user_policy_text(self: Pin<&mut Self>, text: &QString) {
        let text = text.to_string();
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let result = futures_lite::future::block_on(async {
                let connection = Connection::system().await.map_err(|e| error_name(&e))?;
                write_policy(&connection, &text).await
            });
            let _ = qt.queue(move |mut object| {
                object
                    .as_mut()
                    .set_error(QString::from(result.err().unwrap_or_default().as_str()));
                object.as_mut().refresh();
            });
        });
    }

    /// Sets the caller's first PIN.
    pub fn set_pin(self: Pin<&mut Self>, new_pin: &QString) {
        self.run_pin(None, Zeroizing::new(new_pin.to_string().into_bytes()));
    }

    /// Changes the caller's PIN.
    pub fn change_pin(self: Pin<&mut Self>, current_pin: &QString, new_pin: &QString) {
        self.run_pin(
            Some(Zeroizing::new(current_pin.to_string().into_bytes())),
            Zeroizing::new(new_pin.to_string().into_bytes()),
        );
    }

    /// Runs a PIN change on a thread of its own and says how it ended in `pinResult`.
    fn run_pin(
        mut self: Pin<&mut Self>,
        current: Option<Zeroizing<Vec<u8>>>,
        new: Zeroizing<Vec<u8>>,
    ) {
        self.as_mut().set_pin_result(QString::from("running"));
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let socket = PathBuf::from(PIN_SOCKET);
            let result = futures_lite::future::block_on(async {
                let connection = Connection::system().await.map_err(|e| error_name(&e))?;
                pin_flow(&connection, &socket, my_uid(), current, new).await
            });
            let text = match result {
                Ok(()) => "success".to_string(),
                Err(why) => why,
            };
            let _ = qt.queue(move |mut object| {
                object.as_mut().set_pin_result(QString::from(text.as_str()));
                object.as_mut().refresh();
            });
        });
    }
}

#[cfg(test)]
mod tests;
