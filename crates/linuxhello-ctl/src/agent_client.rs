//! Setting and changing the caller's PIN through the Agent: `linuxhello-ctl pin set` and
//! `linuxhello-ctl pin change` (ADR-0021, amendment 2026-11-20).
//!
//! A person who has never used PINs may read this as: the command asks for the PIN, then talks to
//! the Agent in the steps the Agent requires. It opens a *prompt* (the Agent's word for one
//! attempt), starts the job, and for each PIN first says over the bus "a PIN is coming" and then
//! sends it on a private socket, because a PIN must never be a bus message. It then waits for the
//! prompt's outcome. The prompt belongs to the bus connection that opened it, so every step uses
//! one connection. Like every part of this tool it starts no program (ADR-0026).
//!
//! The PINs are read without echo from the terminal and wiped after use. Typing the new PIN twice
//! and comparing the two is done here, before anything is sent.
//!
//! Before it asks for anything, the command asks the Agent whether the account has a PIN
//! (`GetPinState`) and which rules a PIN must follow (`GetPinRules`). It says so in words when
//! `pin set` meets a PIN that exists, or `pin change` meets none, shows the rules, and names the rule
//! a new PIN breaks without sending it (`a_set_for_a_user_who_has_a_pin_says_to_use_pin_change`,
//! `a_pin_that_breaks_a_rule_is_refused_by_name_and_not_sent`). When the Agent cannot answer these
//! questions the command goes on without them, and the Agent decides as before.
//!
//! C4 component: `cliAgentClient` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use futures_lite::StreamExt;
use linuxhello_dbus::{PromptId, AGENT_BUS_NAME, AGENT_INTERFACE, AGENT_OBJECT_PATH};
use zbus::message::Type;
use zbus::{Connection, MatchRule, MessageStream};
use zeroize::Zeroizing;

/// How long to wait for the outcome after the last PIN was sent. A change stretches two PINs and
/// asks the TPM, which takes well under a second; a lockout reply is as quick.
const OUTCOME_WAIT: Duration = Duration::from_secs(20);

/// The reply byte of the PIN socket for an accepted PIN (`REPLY_ACCEPTED` of the Agent).
const REPLY_ACCEPTED: u8 = 0;

/// Where the PINs come from: the terminal in production, a script in a test.
pub trait Pins {
    /// One PIN, asked with `label` and read without echo; `None` when none can be read.
    fn read(&mut self, label: &str) -> Option<Zeroizing<Vec<u8>>>;
}

/// Reads PINs from the terminal without echo.
pub struct Terminal;

impl Pins for Terminal {
    fn read(&mut self, label: &str) -> Option<Zeroizing<Vec<u8>>> {
        use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};
        let stdin = std::io::stdin();
        let mut stderr = std::io::stderr();
        let _ = write!(stderr, "{label}: ");
        let _ = stderr.flush();
        // Without echo while the PIN is typed; the old setting is put back whatever happens.
        let saved = tcgetattr(&stdin).ok();
        if let Some(saved) = &saved {
            let mut quiet = saved.clone();
            quiet.local_modes.remove(LocalModes::ECHO);
            let _ = tcsetattr(&stdin, OptionalActions::Now, &quiet);
        }
        let mut line = Zeroizing::new(String::new());
        let read = std::io::stdin().read_line(&mut line);
        if let Some(saved) = &saved {
            let _ = tcsetattr(&stdin, OptionalActions::Now, saved);
            let _ = writeln!(stderr);
        }
        read.ok()?;
        let text = line.trim_end_matches(['\n', '\r']);
        Some(Zeroizing::new(text.as_bytes().to_vec()))
    }
}

/// What `pin set` says when the account has a PIN already.
const HAS_A_PIN: &str = "This account already has a PIN. To change it, run `linuxhello-ctl pin change`. \
A forgotten PIN cannot be reset with this tool yet; the prototype guide (docs/prototype.md) says how \
to start over.";

/// What `pin change` says when the account has no PIN.
const HAS_NO_PIN: &str = "This account has no PIN yet. Set one with `linuxhello-ctl pin set`.";

/// The PIN rules as `GetPinRules` gives them: the shortest and longest length in characters, and
/// the kinds of characters (`digits`, `lowercase`, `uppercase`, `special`) that are required and
/// that are not allowed. A kind in neither list is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// Shortest allowed PIN, in characters.
    pub min_length: u32,
    /// Longest allowed PIN, in characters.
    pub max_length: u32,
    /// Kinds of characters a PIN must have.
    pub required: Vec<String>,
    /// Kinds of characters a PIN must not have.
    pub disallowed: Vec<String>,
}

/// What the Agent said about the account before anything was asked; `None` where it could not say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Facts {
    /// Whether the account has a PIN.
    has_pin: Option<bool>,
    /// The rules a new PIN must follow.
    rules: Option<Rules>,
}

/// The words for a kind of character, as the rules name it.
fn kind_words(kind: &str) -> &str {
    match kind {
        "digits" => "a digit",
        "lowercase" => "a lower-case letter",
        "uppercase" => "an upper-case letter",
        "special" => "a character that is not a letter or a digit",
        other => other,
    }
}

/// Whether `text` has a character of `kind`, counted as the Agent counts it: digits are ASCII
/// digits, letters are letters of any alphabet with a case, special is anything else.
fn has_kind(text: &str, kind: &str) -> bool {
    match kind {
        "digits" => text.chars().any(|c| c.is_ascii_digit()),
        "lowercase" => text.chars().any(char::is_lowercase),
        "uppercase" => text.chars().any(char::is_uppercase),
        "special" => text.chars().any(|c| !c.is_alphanumeric()),
        _ => false,
    }
}

/// The rules in one sentence, shown before the first PIN is asked.
fn rules_sentence(rules: &Rules) -> String {
    let mut sentence = format!(
        "A PIN has {} to {} characters",
        rules.min_length, rules.max_length
    );
    for kind in &rules.required {
        sentence.push_str(&format!(", with at least {}", kind_words(kind)));
    }
    for kind in &rules.disallowed {
        sentence.push_str(&format!(
            ", and no {}",
            kind_words(kind)
                .trim_start_matches("a ")
                .trim_start_matches("an ")
        ));
    }
    sentence.push('.');
    sentence
}

/// The rule `pin` breaks, in words, or `None` when it follows every rule. The same checks as the
/// Agent's, so a PIN refused here would be refused there; a PIN that is not text is left to the
/// Agent (`the_rule_check_agrees_with_the_agent`).
fn broken_rule(pin: &[u8], rules: &Rules) -> Option<String> {
    let text = std::str::from_utf8(pin).ok()?;
    let length = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
    if length < rules.min_length {
        return Some(format!(
            "The new PIN is too short: it needs at least {} characters.",
            rules.min_length
        ));
    }
    if length > rules.max_length {
        return Some(format!(
            "The new PIN is too long: it may have at most {} characters.",
            rules.max_length
        ));
    }
    if let Some(kind) = rules.required.iter().find(|k| !has_kind(text, k)) {
        return Some(format!("The new PIN needs {}.", kind_words(kind)));
    }
    if let Some(kind) = rules.disallowed.iter().find(|k| has_kind(text, k)) {
        return Some(format!("The new PIN may not have {}.", kind_words(kind)));
    }
    None
}

/// Asks the Agent whether the account has a PIN and which rules apply. A question it cannot
/// answer leaves its field `None`.
async fn facts(connection: &Connection) -> Facts {
    let has_pin = match call(connection, "GetPinState", &()).await {
        Ok(reply) => reply
            .body()
            .deserialize::<(bool, u64)>()
            .ok()
            .map(|(has, _)| has),
        Err(_) => None,
    };
    let rules = match call(connection, "GetPinRules", &()).await {
        Ok(reply) => reply
            .body()
            .deserialize::<(u32, u32, Vec<String>, Vec<String>)>()
            .ok()
            .map(|(min_length, max_length, required, disallowed)| Rules {
                min_length,
                max_length,
                required,
                disallowed,
            }),
        Err(_) => None,
    };
    Facts { has_pin, rules }
}

/// What the person is told when the job ends, and the exit code: 0 done, 1 failed. `checked` says
/// whether the new PIN was checked against the rules here already, which leaves fewer reasons.
fn describe(result: &str, reason: &str, seconds: u32, checked: bool) -> (String, u8) {
    match (result, reason) {
        ("success", _) => ("Done.".to_string(), 0),
        ("locked-out", _) => (
            format!(
                "Too many wrong PINs. Try again in {} minutes.",
                seconds.div_ceil(60).max(1)
            ),
            1,
        ),
        ("failure", "not-recognised") => ("The current PIN is wrong.".to_string(), 1),
        ("failure", "timeout") => ("No PIN arrived in time.".to_string(), 1),
        _ if checked => (
            "The new PIN was not accepted. It follows the PIN rules, so it is the same as the \
             current PIN or one used before, or the TPM did not answer."
                .to_string(),
            1,
        ),
        _ => (
            "The PIN was not accepted. It may break the PIN rules (length, kinds of characters), \
             be the same as the current PIN or one used before, or the TPM did not answer."
                .to_string(),
            1,
        ),
    }
}

/// Sends one PIN on the socket and says whether the Agent accepted it.
fn send_pin(socket: &Path, pin: &[u8]) -> Result<bool, String> {
    let length = u16::try_from(pin.len()).map_err(|_| "The PIN is too long.".to_string())?;
    let mut stream = UnixStream::connect(socket)
        .map_err(|_| "The Agent's PIN socket is not available.".to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut frame = Zeroizing::new(length.to_be_bytes().to_vec());
    frame.extend_from_slice(pin);
    stream
        .write_all(&frame)
        .and_then(|()| stream.shutdown(std::net::Shutdown::Write))
        .map_err(|_| "The PIN could not be sent.".to_string())?;
    let mut reply = [1_u8; 1];
    stream
        .read_exact(&mut reply)
        .map_err(|_| "The Agent did not answer.".to_string())?;
    Ok(reply[0] == REPLY_ACCEPTED)
}

/// One call of the Agent on `connection`.
async fn call<B>(connection: &Connection, member: &str, body: &B) -> Result<zbus::Message, String>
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
        .map_err(|e| match e {
            zbus::Error::MethodError(name, _, _) => format!("The Agent refused ({name})."),
            other => format!("The Agent did not answer: {other}."),
        })
}

/// Sets (`change` false) or changes (`change` true) the PIN of the user `uid` through the Agent on
/// `connection`, with the PINs from `pins` sent on `socket`. Writes what happened to `out` and
/// returns the exit code.
pub fn run(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    change: bool,
    pins: &mut dyn Pins,
    out: &mut dyn Write,
) -> u8 {
    let facts = futures_lite::future::block_on(facts(connection));
    match (facts.has_pin, change) {
        (Some(true), false) => {
            let _ = writeln!(out, "{HAS_A_PIN}");
            return 1;
        }
        (Some(false), true) => {
            let _ = writeln!(out, "{HAS_NO_PIN}");
            return 1;
        }
        _ => {}
    }
    if let Some(rules) = &facts.rules {
        let _ = writeln!(out, "{}", rules_sentence(rules));
    }
    // The PINs are read first, so that a typing mistake costs no prompt and no wrong-PIN count.
    let current = if change {
        let Some(pin) = pins.read("Current PIN") else {
            let _ = writeln!(out, "No PIN was read.");
            return 1;
        };
        Some(pin)
    } else {
        None
    };
    let Some(new) = pins.read("New PIN") else {
        let _ = writeln!(out, "No PIN was read.");
        return 1;
    };
    let Some(again) = pins.read("New PIN again") else {
        let _ = writeln!(out, "No PIN was read.");
        return 1;
    };
    if *new != *again {
        let _ = writeln!(
            out,
            "The two new PINs are not the same. Nothing was changed."
        );
        return 1;
    }
    if let Some(broken) = facts.rules.as_ref().and_then(|r| broken_rule(&new, r)) {
        let _ = writeln!(out, "{broken} Nothing was changed.");
        return 1;
    }
    match futures_lite::future::block_on(flow(connection, socket, uid, change, current, new)) {
        Ok((result, reason, seconds)) => {
            let (text, code) = describe(&result, &reason, seconds, facts.rules.is_some());
            let _ = writeln!(out, "{text}");
            code
        }
        Err(text) => {
            let _ = writeln!(out, "{text}");
            1
        }
    }
}

/// The steps with the Agent; returns the prompt's `(result, reason, seconds)`.
async fn flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    change: bool,
    current: Option<Zeroizing<Vec<u8>>>,
    new: Zeroizing<Vec<u8>>,
) -> Result<(String, String, u32), String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let session = format!("{}-{nanos}", std::process::id());
    let prompt = PromptId::derive("linuxhello-ctl", "pin", &session);
    let id = prompt.as_str();

    // Listen before anything starts, so that the outcome cannot be missed.
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .interface(AGENT_INTERFACE)
        .member("Result")
        .build()
        .map_err(|e| format!("Cannot listen to the Agent: {e}."))?;
    let mut heard = MessageStream::for_match_rule(rule, connection, None)
        .await
        .map_err(|e| format!("Cannot listen to the Agent: {e}."))?;

    call(connection, "OpenPrompt", &(id, i64::from(uid))).await?;
    let outcome = async {
        call(connection, "Subscribe", &(id,)).await?;
        call(
            connection,
            if change { "ChangePin" } else { "SetPin" },
            &(id,),
        )
        .await
        .map_err(|text| {
            // The Agent refuses a set where a PIN exists, and a change where none does, as an
            // invalid argument; say which in words when GetPinState could not.
            if text.contains("io.github.LinuxHello.Error.InvalidArgument") {
                if change { HAS_NO_PIN } else { HAS_A_PIN }.to_string()
            } else {
                text
            }
        })?;
        let mut to_send = Vec::new();
        to_send.extend(current);
        to_send.push(new);
        for pin in &to_send {
            call(connection, "ExpectPin", &(id,)).await?;
            if !send_pin(socket, pin)? {
                return Err("The Agent did not accept the PIN.".to_string());
            }
        }
        let waiting = async {
            while let Some(Ok(message)) = heard.next().await {
                if let Ok((prompt, result, reason, seconds)) =
                    message
                        .body()
                        .deserialize::<(String, String, String, u32)>()
                {
                    if prompt == id {
                        return Some((result, reason, seconds));
                    }
                }
            }
            None
        };
        let timeout = async {
            async_io::Timer::after(OUTCOME_WAIT).await;
            None
        };
        futures_lite::future::or(waiting, timeout)
            .await
            .ok_or_else(|| "The Agent gave no answer in time.".to_string())
    }
    .await;
    let _ = call(connection, "ClosePrompt", &(id,)).await;
    outcome
}

#[cfg(test)]
mod tests;
