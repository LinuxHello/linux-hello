//! The Rust behind the `AgentSettings` QML object, through which Linux Hello's page in System
//! Settings reads and changes the caller's own settings (#322, ADR-0027).
//!
//! `refresh()` reads the conditions (`GetStatus`), the PIN's state (`GetPinState`), the PIN rules
//! (`GetPinRules`), the policy in force with what the administrator manages (`GetEffectivePolicy`)
//! and the user's own layer (`GetUserPolicy`), and hands each to QML as JSON. `setUserPolicyText(text, pin)`
//! writes the user's layer: `SetUserPolicy` on a prompt, with the PIN on the PIN socket, as the
//! Agent asks before it changes how the person signs in (ADR-0018, amendment of 2026-12-06;
//! `saving_the_policy_sends_the_toml_unchanged_and_the_pin_only_over_the_pin_socket`). The Agent
//! refuses what the administrator forbids, the page only shows it; how the save ended is
//! `policyResult`. `setPin(new)` and `changePin(current, new)` run a PIN change as
//! `linuxhello-ctl pin` does: `OpenPrompt`, `Subscribe`, `SetPin` or `ChangePin`, then for each PIN
//! `ExpectPin` and the PIN itself on the Agent's PIN socket, never on the bus (ADR-0021,
//! `a_pin_goes_only_over_the_pin_socket_and_never_on_the_bus`), then the prompt's `Result`.
//!
//! The face sheet (#323, ADR-0027 point 3) works the same way: `refresh()` also asks `HasFace`;
//! `enrolFace(pin)` runs `EnrolFace` on a prompt with the PIN on the PIN socket
//! (`recording_a_face_sends_the_pin_only_over_the_pin_socket`), `testFace()` runs `TestFace` on a
//! prompt with no PIN, and `deleteFace()` calls `DeleteFace`. How each ended is `faceResult`.
//!
//! The fingers (#323): `refresh()` also asks `ListFingerprints`; `enrolFinger(finger, pin)` runs
//! `EnrolFingerprint` on a prompt with the PIN on the PIN socket and shows each `EnrolProgress` step
//! in `fingerProgress` (`each_touch_of_a_finger_recording_reaches_the_page`);
//! `deleteFinger(finger)` calls `DeleteFingerprint`. "I forgot my PIN" is `reset()`: `Reset` on a
//! prompt, which makes polkit ask the person for the account password (ADR-0003, ADR-0027 point 5);
//! no PIN is sent (`a_reset_sends_no_pin`). So that the page can name what a reset takes away,
//! `refresh()` also asks `ListPasskeyWebsites` (ADR-0027, amendment of 2026-12-22); a list that
//! cannot be read is `null`, never empty (`a_website_list_that_cannot_be_read_is_null_never_empty`).
//!
//! The passkey file (#706), the KeePassXC file that holds the passkeys a person can copy to another
//! computer: `setPasskeyFile(pin, password)` runs `SetPasskeyFile` on a prompt and sends the PIN and
//! then the file's password on the PIN socket (ADR-0021, amendment of 2026-12-23;
//! `setting_up_the_passkey_file_sends_both_secrets_only_over_the_pin_socket`). How it ended is
//! `passkeyFileResult`. So that the page can ask for a new password twice, `refresh()` looks whether
//! the file is there; it never opens it.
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
pub(crate) const PIN_SOCKET: &str = "/run/linuxhello/pin.sock";

/// The reply byte of the PIN socket for an accepted PIN.
const REPLY_ACCEPTED: u8 = 0;

/// How long a PIN change may take before the page says the Agent gave no answer.
const OUTCOME_WAIT: Duration = Duration::from_secs(60);

/// The passkey file below the home directory (the same value as `FILE` in the KeePassXC bridge's
/// `server.rs`, the one program that opens it).
const PASSKEY_FILE: &str = ".local/share/linuxhello/passkeys.kdbx";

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
    /// `{"has": bool}`: whether the person has a face model; `null` when the Agent cannot say
    /// (no face helper, or Howdy not installed), and the face sheet is then hidden.
    pub(crate) face_json: QString,
    /// The last face action: empty, `recording`, `testing`, `deleting`, then `recorded`,
    /// `recognised`, `deleted`, or why it failed (`failure: no-face`, `Unavailable`, …).
    pub(crate) face_result: QString,
    /// The enrolled fingers by `fprintd`'s names, `["right-index-finger", …]`; `null` when the
    /// Agent cannot say (no fingerprint reader or no `fprintd`), and the finger section is hidden.
    pub(crate) fingers_json: QString,
    /// The websites for which the person has a passkey in the TPM, by name, `["bank.example", …]`;
    /// `null` when the Agent cannot say, which is not the same as none.
    pub(crate) websites_json: QString,
    /// The last finger action: empty, `recording`, `deleting`, then `recorded`, `deleted`, or why
    /// it failed (`failure: duplicate`, …).
    pub(crate) finger_result: QString,
    /// The last step of a finger recording, `{"step": "lift", "done": 2, "needed": 0}`, or empty.
    pub(crate) finger_progress: QString,
    /// The last reset: empty, `resetting`, `reset`, or why not (`cancelled: `, `failure: …`).
    pub(crate) reset_result: QString,
    /// The last save of the user's layer: empty, `saving`, `saved`, or why not
    /// (`failure: not-recognised` for a wrong PIN, `InvalidPolicy`, …).
    pub(crate) policy_result: QString,
    /// Whether the person has a passkey file, `{"exists": bool}`; `null` when the home directory is
    /// not known.
    pub(crate) passkey_file_json: QString,
    /// The last set-up of the passkey file: empty, `running`, `ready`, or why not (`failure:
    /// not-recognised` for a wrong PIN, `failure: ` for a password that does not open the file, …).
    pub(crate) passkey_file_result: QString,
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
    /// See [`AgentSettingsRust::face_json`]. A refusal here is not a page error: a machine without
    /// Howdy has no face sheet, and the rest of the page works.
    pub(crate) face: String,
    /// See [`AgentSettingsRust::fingers_json`]; a refusal here is not a page error either.
    pub(crate) fingers: String,
    /// See [`AgentSettingsRust::websites_json`]; a refusal here is not a page error either.
    pub(crate) websites: String,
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
pub(crate) async fn call<B>(
    connection: &Connection,
    member: &str,
    body: &B,
) -> zbus::Result<Message>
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
    snapshot.face = match read::<bool>(connection, "HasFace").await {
        Ok(has) => json!({ "has": has }).to_string(),
        Err(_) => "null".to_string(),
    };
    snapshot.fingers = match read::<Vec<String>>(connection, "ListFingerprints").await {
        Ok(fingers) => json!(fingers).to_string(),
        Err(_) => "null".to_string(),
    };
    snapshot.websites = match read::<Vec<String>>(connection, "ListPasskeyWebsites").await {
        Ok(websites) => json!(websites).to_string(),
        Err(_) => "null".to_string(),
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

/// Writes the user's own policy layer: `SetUserPolicy` on a prompt, with the caller's PIN on the
/// PIN socket after it, as the Agent asks (ADR-0018, amendment of 2026-12-06). `text` goes to the
/// Agent unchanged, and the PIN never goes on the bus
/// (`saving_the_policy_sends_the_toml_unchanged_and_the_pin_only_over_the_pin_socket`). `Ok(())`
/// once the layer is stored; otherwise as for [`pin_flow`] (`InvalidPolicy` for a text the schema
/// refuses, `failure: not-recognised` for a wrong PIN).
///
/// # Errors
///
/// As described; never the PIN.
pub(crate) async fn write_policy_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    text: &str,
    pin: Zeroizing<Vec<u8>>,
) -> Result<(), String> {
    prompt_flow(
        connection,
        socket,
        uid,
        "policy",
        ("SetUserPolicy", Some(text)),
        &[pin],
        &mut |_, _, _| {},
    )
    .await
}

/// Sends one PIN on the PIN socket: two bytes of length, the PIN, and the Agent's reply byte.
pub(crate) fn send_pin(socket: &Path, pin: &[u8]) -> Result<bool, String> {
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
    let member = if current.is_some() {
        "ChangePin"
    } else {
        "SetPin"
    };
    let pins: Vec<Zeroizing<Vec<u8>>> = current.into_iter().chain(std::iter::once(new)).collect();
    prompt_flow(
        connection,
        socket,
        uid,
        "pin",
        (member, None),
        &pins,
        &mut |_, _, _| {},
    )
    .await
}

/// Sets up the caller's passkey file: `SetPasskeyFile` on a prompt, with the PIN and then the file's
/// `password` on the PIN socket. `Ok(())` for `success`; otherwise as for [`pin_flow`], and
/// `failure: ` without a reason when the PIN was right but the file was not set up.
///
/// # Errors
///
/// As described; never the PIN or the password.
pub(crate) async fn passkey_file_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    pin: Zeroizing<Vec<u8>>,
    password: Zeroizing<Vec<u8>>,
) -> Result<(), String> {
    prompt_flow(
        connection,
        socket,
        uid,
        "passkey-file",
        ("SetPasskeyFile", None),
        &[pin, password],
        &mut |_, _, _| {},
    )
    .await
}

/// What `passkeyFileJson` says about the passkey file below `home`: whether something is there, and
/// nothing else (`the_page_is_told_only_whether_there_is_a_passkey_file`).
pub(crate) fn passkey_file_json(home: Option<&std::ffi::OsStr>) -> String {
    match home.map(Path::new).filter(|home| home.is_absolute()) {
        Some(home) => json!({ "exists": home.join(PASSKEY_FILE).exists() }).to_string(),
        None => "null".to_string(),
    }
}

/// Records a face model for the caller: `EnrolFace` on a prompt, with the caller's PIN on the PIN
/// socket first, as the Agent asks (ADR-0027, point 3). `Ok(())` for `success`; otherwise as for
/// [`pin_flow`] (`failure: no-face`, `failure: too-dark`, `failure: not-recognised` for a wrong
/// PIN).
///
/// # Errors
///
/// As described; never the PIN.
pub(crate) async fn enrol_face_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    pin: Zeroizing<Vec<u8>>,
) -> Result<(), String> {
    prompt_flow(
        connection,
        socket,
        uid,
        "face",
        ("EnrolFace", None),
        &[pin],
        &mut |_, _, _| {},
    )
    .await
}

/// Tests the caller's face once: `TestFace` on a prompt, with no PIN. `Ok(())` when the face was
/// recognised; otherwise as for [`pin_flow`] (`failure: not-recognised`, `failure: too-dark`).
///
/// # Errors
///
/// As described.
pub(crate) async fn test_face_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
) -> Result<(), String> {
    prompt_flow(
        connection,
        socket,
        uid,
        "face",
        ("TestFace", None),
        &[],
        &mut |_, _, _| {},
    )
    .await
}

/// Deletes every face model of the caller.
///
/// # Errors
///
/// The Agent's error name, such as `Unavailable`.
pub(crate) async fn delete_face(connection: &Connection) -> Result<(), String> {
    call(connection, "DeleteFace", &())
        .await
        .map(|_| ())
        .map_err(|e| error_name(&e))
}

/// Records one of the caller's fingers: `EnrolFingerprint` on a prompt, with the caller's PIN on
/// the PIN socket first, as the Agent asks (ADR-0027, point 2). Each `EnrolProgress` step goes to
/// `on_step` as `(step, done, needed)`. `Ok(())` for `success`; otherwise as for [`pin_flow`]
/// (`failure: duplicate`, `failure: not-recognised` for a wrong PIN).
///
/// # Errors
///
/// As described; never the PIN.
pub(crate) async fn enrol_finger_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    finger: &str,
    pin: Zeroizing<Vec<u8>>,
    on_step: &mut (dyn FnMut(&str, u32, u32) + Send),
) -> Result<(), String> {
    prompt_flow(
        connection,
        socket,
        uid,
        "finger",
        ("EnrolFingerprint", Some(finger)),
        &[pin],
        on_step,
    )
    .await
}

/// Deletes one of the caller's fingers.
///
/// # Errors
///
/// The Agent's error name, such as `InvalidArgument` or `Unavailable`.
pub(crate) async fn delete_finger(connection: &Connection, finger: &str) -> Result<(), String> {
    call(connection, "DeleteFingerprint", &(finger,))
        .await
        .map(|_| ())
        .map_err(|e| error_name(&e))
}

/// The reset after a forgotten PIN (ADR-0003, ADR-0027 point 5): `Reset` on a prompt; polkit asks
/// the person for the account password in its own dialog, and the page sends no PIN. `Ok(())` when
/// the PIN and the keys it opened are gone, so that a new PIN can be set.
///
/// # Errors
///
/// As for [`pin_flow`]: `cancelled: ` when the person closed polkit's dialog, `failure:
/// not-recognised` when polkit said no.
pub(crate) async fn reset_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
) -> Result<(), String> {
    prompt_flow(
        connection,
        socket,
        uid,
        "reset",
        ("Reset", None),
        &[],
        &mut |_, _, _| {},
    )
    .await
}

/// Runs `member` (with the argument after the prompt id, if any) on a new prompt of the caller's
/// that `purpose` names, sends each of `pins` on the PIN socket after an `ExpectPin`, hands each
/// `EnrolProgress` step of the prompt to `on_step`, and waits for the prompt's `Result`. `Ok(())`
/// for `success`; otherwise the Agent's error name, or the result and its reason. The prompt is
/// closed in every case.
///
/// # Errors
///
/// As described; never a PIN or anything derived from one.
async fn prompt_flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    purpose: &str,
    (member, argument): (&str, Option<&str>),
    pins: &[Zeroizing<Vec<u8>>],
    on_step: &mut (dyn FnMut(&str, u32, u32) + Send),
) -> Result<(), String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let session = format!("{}-{nanos}", std::process::id());
    let prompt = PromptId::derive("linuxhello-settings", purpose, &session);
    let id = prompt.as_str();
    // Listen before anything starts, so that neither a step nor the outcome can be missed.
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(AGENT_INTERFACE)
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
        match argument {
            Some(argument) => call(connection, member, &(id, argument)).await,
            None => call(connection, member, &(id,)).await,
        }
        .map_err(|e| error_name(&e))?;
        for pin in pins {
            call(connection, "ExpectPin", &(id,))
                .await
                .map_err(|e| error_name(&e))?;
            if !send_pin(socket, pin)? {
                return Err("Refused".to_string());
            }
        }
        let waiting = async {
            while let Some(Ok(message)) = heard.next().await {
                let header = message.header();
                let signal = header.member().map(|m| m.as_str().to_string());
                match signal.as_deref() {
                    Some("Result") => {
                        if let Ok((prompt, result, reason, _seconds)) = message
                            .body()
                            .deserialize::<(String, String, String, u32)>()
                        {
                            if prompt == id {
                                return Some((result, reason));
                            }
                        }
                    }
                    Some("EnrolProgress") => {
                        if let Ok((prompt, step, done, needed)) =
                            message.body().deserialize::<(String, String, u32, u32)>()
                        {
                            if prompt == id {
                                on_step(&step, done, needed);
                            }
                        }
                    }
                    _ => {}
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
                        face: "null".into(),
                        fingers: "null".into(),
                        websites: "null".into(),
                        error: "Unavailable".into(),
                    },
                }
            });
            let passkey_file = passkey_file_json(std::env::var_os("HOME").as_deref());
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
                object.as_mut().set_face_json(QString::from(&snapshot.face));
                object
                    .as_mut()
                    .set_fingers_json(QString::from(&snapshot.fingers));
                object
                    .as_mut()
                    .set_websites_json(QString::from(&snapshot.websites));
                object
                    .as_mut()
                    .set_passkey_file_json(QString::from(&passkey_file));
                object.as_mut().set_error(QString::from(&snapshot.error));
            });
        });
    }

    /// Writes the user's own policy layer after the PIN, on a thread of its own, then reads
    /// everything again; says how it ended in `policyResult` (`saved`, or why not).
    pub fn set_user_policy_text(self: Pin<&mut Self>, text: &QString, pin: &QString) {
        let text = text.to_string();
        let pin = Zeroizing::new(pin.to_string().into_bytes());
        self.run_action(
            Self::set_policy_result,
            "saving",
            "saved",
            move |connection, socket| {
                Box::pin(async move {
                    write_policy_flow(connection, socket, my_uid(), &text, pin).await
                })
            },
        );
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

    /// Sets up the caller's passkey file after the PIN; `passkeyFileResult` becomes `ready`, or why not.
    pub fn set_passkey_file(self: Pin<&mut Self>, pin: &QString, password: &QString) {
        let pin = Zeroizing::new(pin.to_string().into_bytes());
        let password = Zeroizing::new(password.to_string().into_bytes());
        self.run_action(
            Self::set_passkey_file_result,
            "running",
            "ready",
            move |connection, socket| {
                Box::pin(async move {
                    passkey_file_flow(connection, socket, my_uid(), pin, password).await
                })
            },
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

    /// Records a face model for the caller after the PIN, on a thread of its own; says how it
    /// ended in `faceResult` (`recorded`, or why not).
    pub fn enrol_face(self: Pin<&mut Self>, pin: &QString) {
        let pin = Zeroizing::new(pin.to_string().into_bytes());
        self.run_action(
            Self::set_face_result,
            "recording",
            "recorded",
            move |connection, socket| {
                Box::pin(async move { enrol_face_flow(connection, socket, my_uid(), pin).await })
            },
        );
    }

    /// Tests the caller's face once; `faceResult` becomes `recognised`, or why not.
    pub fn test_face(self: Pin<&mut Self>) {
        self.run_action(
            Self::set_face_result,
            "testing",
            "recognised",
            |connection, socket| {
                Box::pin(async move { test_face_flow(connection, socket, my_uid()).await })
            },
        );
    }

    /// Deletes the caller's face models; `faceResult` becomes `deleted`, or why not.
    pub fn delete_face(self: Pin<&mut Self>) {
        self.run_action(
            Self::set_face_result,
            "deleting",
            "deleted",
            |connection, _socket| Box::pin(async move { delete_face(connection).await }),
        );
    }

    /// Records one of the caller's fingers after the PIN; each step goes to `fingerProgress`, the
    /// end to `fingerResult` (`recorded`, or why not).
    pub fn enrol_finger(mut self: Pin<&mut Self>, finger: &QString, pin: &QString) {
        let finger = finger.to_string();
        let pin = Zeroizing::new(pin.to_string().into_bytes());
        self.as_mut().set_finger_progress(QString::default());
        let steps = self.qt_thread();
        self.run_action(
            Self::set_finger_result,
            "recording",
            "recorded",
            move |connection, socket| {
                Box::pin(async move {
                    let mut on_step = move |step: &str, done: u32, needed: u32| {
                        let text =
                            json!({"step": step, "done": done, "needed": needed}).to_string();
                        let _ = steps.queue(move |mut object| {
                            object
                                .as_mut()
                                .set_finger_progress(QString::from(text.as_str()));
                        });
                    };
                    enrol_finger_flow(connection, socket, my_uid(), &finger, pin, &mut on_step)
                        .await
                })
            },
        );
    }

    /// Deletes one of the caller's fingers; `fingerResult` becomes `deleted`, or why not.
    pub fn delete_finger(self: Pin<&mut Self>, finger: &QString) {
        let finger = finger.to_string();
        self.run_action(
            Self::set_finger_result,
            "deleting",
            "deleted",
            move |connection, _socket| {
                Box::pin(async move { delete_finger(connection, &finger).await })
            },
        );
    }

    /// Starts the reset after a forgotten PIN; `resetResult` becomes `reset`, or why not.
    pub fn reset(self: Pin<&mut Self>) {
        self.run_action(
            Self::set_reset_result,
            "resetting",
            "reset",
            |connection, socket| {
                Box::pin(async move { reset_flow(connection, socket, my_uid()).await })
            },
        );
    }

    /// Runs one action on a thread of its own: the result property that `set_result` sets is
    /// `running` while it runs, then `done` or why it failed, and the page reads everything again.
    fn run_action<F>(
        mut self: Pin<&mut Self>,
        set_result: fn(Pin<&mut Self>, QString),
        running: &'static str,
        done: &'static str,
        action: F,
    ) where
        F: for<'a> FnOnce(
                &'a Connection,
                &'a Path,
            ) -> core::pin::Pin<
                Box<dyn core::future::Future<Output = Result<(), String>> + Send + 'a>,
            > + Send
            + 'static,
    {
        set_result(self.as_mut(), QString::from(running));
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let socket = PathBuf::from(PIN_SOCKET);
            let result = futures_lite::future::block_on(async {
                let connection = Connection::system().await.map_err(|e| error_name(&e))?;
                action(&connection, &socket).await
            });
            let text = match result {
                Ok(()) => done.to_string(),
                Err(why) => why,
            };
            let _ = qt.queue(move |mut object| {
                set_result(object.as_mut(), QString::from(text.as_str()));
                object.as_mut().refresh();
            });
        });
    }
}

#[cfg(test)]
mod tests;
