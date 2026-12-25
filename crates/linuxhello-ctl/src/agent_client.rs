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
//! `linuxhello-ctl passkey-file` works the same way with other secrets (ADR-0021, amendment of
//! 2026-12-23): it sets up the caller's passkey file, the KeePassXC file that holds the portable
//! passkeys, with the PIN and then the file's password.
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
/// asks the TPM, which takes about a second; a lockout reply is as quick. A first PIN makes keys in the
/// TPM, for which the Agent waits up to 50 seconds (#753).
const OUTCOME_WAIT: Duration = Duration::from_secs(60);

/// How long to wait for the outcome of `passkey-file`. The bridge opens the file twice when it makes it,
/// which is slow on purpose, and the Agent gives it up to 40 seconds.
const FILE_OUTCOME_WAIT: Duration = Duration::from_secs(60);

/// The longest password of a passkey file, in bytes: the most the TPM keeps (ADR-0035).
const PASSWORD_BYTES: usize = 128;

/// The reply byte of the PIN socket for an accepted PIN (`REPLY_ACCEPTED` of the Agent).
const REPLY_ACCEPTED: u8 = 0;

/// Where the PINs come from: the terminal in production, a script in a test.
pub trait Pins {
    /// One PIN, asked with `label` and read without echo; `None` when none can be read.
    fn read(&mut self, label: &str) -> Option<Zeroizing<Vec<u8>>>;
}

/// Reads PINs from the terminal without echo.
pub struct Terminal;

/// The most bytes a PIN read from the terminal may have: the Agent's limit (`MAX_PIN_BYTES` of its
/// PIN socket). The PIN is kept in a buffer of this size that never grows, so no copy of it is left
/// behind in memory the allocator has given back.
const PIN_BYTES: usize = 256;

/// The byte the terminal sends for Ctrl-C when it does not turn it into a signal.
const CTRL_C: u8 = 0x03;
/// The byte the terminal sends for Ctrl-D.
const CTRL_D: u8 = 0x04;
/// The bytes terminals send for Backspace.
const BACKSPACE: [u8; 2] = [0x08, 0x7f];

/// Reads one PIN from `input`, one byte at a time, up to Enter or the end of the input, into a buffer
/// of [`PIN_BYTES`] that never grows and is wiped when dropped. Backspace removes the last
/// character. Ctrl-C, or Ctrl-D before anything was typed, cancels: `None`. A PIN longer than the
/// buffer is refused whole, never cut short: `None` once Enter is pressed. Nothing is read ahead of
/// Enter, so no part of the next input is buffered here either
/// (`ctrl_c_while_typing_a_pin_cancels_and_returns_nothing`,
/// `a_pin_longer_than_the_agent_accepts_is_refused_not_cut`, R-28, #370).
fn read_pin(input: &mut impl Read) -> Option<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new([0_u8; PIN_BYTES]);
    let mut used = 0;
    let mut too_long = false;
    let mut byte = [0_u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
        match byte[0] {
            b'\n' | b'\r' => break,
            CTRL_C => return None,
            CTRL_D if used == 0 && !too_long => return None,
            b if BACKSPACE.contains(&b) => {
                // A whole character: the last byte, and the UTF-8 continuation bytes before it.
                while used > 0 {
                    used -= 1;
                    if buffer[used] & 0xC0 != 0x80 {
                        break;
                    }
                }
                buffer[used..].fill(0);
            }
            b => {
                if used < PIN_BYTES {
                    buffer[used] = b;
                    used += 1;
                } else {
                    too_long = true;
                }
            }
        }
    }
    byte.fill(0);
    if too_long {
        return None;
    }
    // Exactly the right capacity, so the copy never grows either.
    let mut pin = Zeroizing::new(Vec::with_capacity(used));
    pin.extend_from_slice(&buffer[..used]);
    Some(pin)
}

/// Standard input read straight from its file descriptor, one call per byte, bypassing the buffer
/// of `std::io::Stdin`, which would keep the PIN in memory nobody wipes.
struct RawStdin;

impl Read for RawStdin {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        rustix::io::read(std::io::stdin(), buf).map_err(std::io::Error::from)
    }
}

impl Pins for Terminal {
    fn read(&mut self, label: &str) -> Option<Zeroizing<Vec<u8>>> {
        use rustix::termios::{
            tcgetattr, tcsetattr, LocalModes, OptionalActions, SpecialCodeIndex,
        };
        let stdin = std::io::stdin();
        let mut stderr = std::io::stderr();
        let _ = write!(stderr, "{label}: ");
        let _ = stderr.flush();
        // While the PIN is typed: no echo, one byte at a time, and Ctrl-C as a byte rather than a
        // signal, so that it cancels through `read_pin` and the old setting is always put back.
        // With the signal, the process would end with echo still off (R-28, #370).
        let saved = tcgetattr(&stdin).ok();
        if let Some(saved) = &saved {
            let mut quiet = saved.clone();
            quiet
                .local_modes
                .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
            quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
            quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
            let _ = tcsetattr(&stdin, OptionalActions::Now, &quiet);
        }
        let pin = read_pin(&mut RawStdin);
        if let Some(saved) = &saved {
            let _ = tcsetattr(&stdin, OptionalActions::Now, saved);
            let _ = writeln!(stderr);
        }
        pin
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
    let mut secrets = Vec::new();
    secrets.extend(current);
    secrets.push(new);
    let job = if change { CHANGE_PIN } else { SET_PIN };
    match futures_lite::future::block_on(flow(connection, socket, uid, &job, &secrets)) {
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

/// Says that there is a file already, or that one is made, and asks for its password: twice for a new
/// file, because a typing mistake would lock the person out of it. `Err` is what the person is told.
fn file_password(
    file: &Path,
    pins: &mut dyn Pins,
    out: &mut dyn Write,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let shown = file.display();
    let is_there = file.exists();
    let _ = if is_there {
        writeln!(out, "Your passkey file is {shown}. Type its password.")
    } else {
        writeln!(
            out,
            "There is no passkey file yet, so {shown} is made. Choose a password for it, and keep \
             it somewhere safe: without it nobody can open the file, not even with your PIN."
        )
    };
    let nothing_read = || "No password was read. Nothing was changed.".to_string();
    let password = pins
        .read("Password of the passkey file")
        .ok_or_else(nothing_read)?;
    if !(1..=PASSWORD_BYTES).contains(&password.len()) {
        return Err(format!(
            "The password needs 1 to {PASSWORD_BYTES} bytes; an accented letter counts as two. \
             Nothing was changed."
        ));
    }
    if !is_there {
        let again = pins.read("The password again").ok_or_else(nothing_read)?;
        if *password != *again {
            return Err("The two passwords are not the same. Nothing was changed.".to_string());
        }
    }
    Ok(password)
}

/// What the person is told when `passkey-file` ends, and the exit code.
fn describe_file(result: &str, reason: &str, seconds: u32, uid: u32) -> (String, u8) {
    match (result, reason) {
        ("success", _) => (
            "Done. Linux Hello can open the file with your PIN.".to_string(),
            0,
        ),
        ("failure", "not-recognised") => ("The PIN is wrong.".to_string(), 1),
        ("locked-out", _) | ("failure", "timeout") => describe(result, reason, seconds, true),
        _ => (
            format!(
                "The passkey file was not set up. Your PIN was right, so either the password does not \
                 open the file, the file holds something besides passkeys, or the KeePassXC bridge did \
                 not run. An administrator can read the reason with \
                 `journalctl -u linuxhello-kpxc-bridge@{uid}.service`."
            ),
            1,
        ),
    }
}

/// Sets up the passkey file of the user `uid` through the Agent on `connection`: asks `pins` for the
/// PIN and the password of `file` and sends them on `socket`. `file` is only named and looked for here;
/// the bridge makes and opens it. Writes what happened to `out` and returns the exit code.
pub fn run_passkey_file(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    file: &Path,
    pins: &mut dyn Pins,
    out: &mut dyn Write,
) -> u8 {
    if futures_lite::future::block_on(facts(connection)).has_pin == Some(false) {
        let _ = writeln!(out, "{HAS_NO_PIN}");
        return 1;
    }
    // Both are read first, so that a typing mistake costs no prompt and no wrong-PIN count.
    let Some(pin) = pins.read("Current PIN") else {
        let _ = writeln!(out, "No PIN was read.");
        return 1;
    };
    let password = match file_password(file, pins, out) {
        Ok(password) => password,
        Err(text) => {
            let _ = writeln!(out, "{text}");
            return 1;
        }
    };
    let secrets = [pin, password];
    let done =
        futures_lite::future::block_on(flow(connection, socket, uid, &SET_PASSKEY_FILE, &secrets));
    let (text, code) = match done {
        Ok((result, reason, seconds)) => describe_file(&result, &reason, seconds, uid),
        Err(text) => (text, 1),
    };
    let _ = writeln!(out, "{text}");
    code
}

/// A job of the Agent that takes secrets on the PIN socket.
struct Job {
    /// The member that starts it.
    member: &'static str,
    /// What is said when the Agent refuses it as an invalid argument, which here means that the
    /// account has a PIN, or has none.
    refused: &'static str,
    /// How long its outcome may take.
    wait: Duration,
}

/// Sets the first PIN.
const SET_PIN: Job = Job {
    member: "SetPin",
    refused: HAS_A_PIN,
    wait: OUTCOME_WAIT,
};

/// Changes the PIN.
const CHANGE_PIN: Job = Job {
    member: "ChangePin",
    refused: HAS_NO_PIN,
    wait: OUTCOME_WAIT,
};

/// Sets up the passkey file.
const SET_PASSKEY_FILE: Job = Job {
    member: "SetPasskeyFile",
    refused: HAS_NO_PIN,
    wait: FILE_OUTCOME_WAIT,
};

/// The steps of `job` with the Agent, which gets `secrets` in their order; returns the prompt's
/// `(result, reason, seconds)`.
async fn flow(
    connection: &Connection,
    socket: &Path,
    uid: u32,
    job: &Job,
    secrets: &[Zeroizing<Vec<u8>>],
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
        call(connection, job.member, &(id,)).await.map_err(|text| {
            // The Agent refuses a set where a PIN exists, and the other jobs where none does, as an
            // invalid argument; say which in words when GetPinState could not.
            if text.contains("io.github.LinuxHello.Error.InvalidArgument") {
                job.refused.to_string()
            } else {
                text
            }
        })?;
        for pin in secrets {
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
            async_io::Timer::after(job.wait).await;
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
