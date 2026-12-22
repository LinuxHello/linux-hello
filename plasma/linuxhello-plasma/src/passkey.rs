//! The Rust behind the `PasskeyRequest` QML object, through which the prompt window shows and
//! answers a waiting passkey request (#646, a part of #175; ADR-0034, point 3).
//!
//! In plain words: a website asks for a passkey, and the Agent starts a small window that names the
//! website. This object is that window's only way to the Agent. `load()` asks which request waits
//! (`GetPasskeyRequest`) and gives QML the website as the Agent names it, and nothing else
//! (`the_window_shows_the_website_the_agent_names`). `askMethods()` asks what can answer the request
//! now (`GetPasskeyMethods`): `fingerprint` is true only while the reader runs, and `pin` when the
//! request takes one (`the_methods_are_the_ones_the_agent_names`). `refuse()` says that the person refused
//! (`RefusePasskeyRequest`). `sendPin(pin)` announces a PIN (`ExpectPasskeyPin`) and then sends it on
//! the Agent's PIN socket, never on the bus (ADR-0021,
//! `the_pin_is_announced_for_the_shown_request_and_sent_only_over_the_pin_socket`).
//!
//! Both answers carry the number of the request that was shown, so an answer to a request that has
//! ended never reaches the next one (`a_refusal_names_the_request_that_was_shown`). The object
//! decides nothing: the Agent checks the PIN, and it answers only the window it started.
//!
//! `phase` tells QML how far the request is: empty before `load()`, `waiting`, `sending`, `sent`,
//! `refused`, or `failed` when nothing waits or the Agent did not take the answer. `sent` does not
//! say that the PIN was right: the Agent stops the window when the request ends.
//!
//! Every call runs on a thread of its own; the window never waits on the bus.
//!
//! C4 component: `agentLink` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use core::pin::Pin;
use std::path::Path;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::QString;
use linuxhello_dbus::AuthMethod;
use zbus::Connection;
use zeroize::Zeroizing;

use crate::bridge::qobject::PasskeyRequest;
use crate::settings::{call, error_name, send_pin, PIN_SOCKET};

/// The Rust side of `PasskeyRequest`.
#[derive(Default)]
pub struct PasskeyRequestRust {
    /// The website of the shown request, as the Agent names it; empty when none is shown.
    pub(crate) website: QString,
    /// How far the request is; see the module's documentation.
    pub(crate) phase: QString,
    /// Whether the fingerprint reader runs for the shown request, as last answered.
    pub(crate) fingerprint: bool,
    /// Whether the shown request takes a PIN, as last answered.
    pub(crate) pin: bool,
    /// The number of the shown request, which every answer names.
    request: Option<u64>,
}

/// The request that waits for the caller's window: its number and the website.
///
/// # Errors
///
/// The Agent's error name; `Denied` when no request waits.
pub(crate) async fn waiting(connection: &Connection) -> Result<(u64, String), String> {
    let reply = call(connection, "GetPasskeyRequest", &())
        .await
        .map_err(|e| error_name(&e))?;
    reply.body().deserialize().map_err(|e| error_name(&e))
}

/// Whether a touch and whether a PIN can answer request `request` now. A question the Agent refuses
/// offers neither (`an_agent_that_refuses_the_question_offers_nothing`), and a method this window
/// does not know is left out.
pub(crate) async fn methods(connection: &Connection, request: u64) -> (bool, bool) {
    let named: Vec<String> = match call(connection, "GetPasskeyMethods", &(request,)).await {
        Ok(reply) => reply.body().deserialize().unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let has = |method: AuthMethod| named.iter().any(|name| name == method.as_wire());
    (has(AuthMethod::Fingerprint), has(AuthMethod::Pin))
}

/// Tells the Agent that the person refused request `request`.
///
/// # Errors
///
/// The Agent's error name; `Denied` when that request does not wait any more.
pub(crate) async fn refuse_request(connection: &Connection, request: u64) -> Result<(), String> {
    call(connection, "RefusePasskeyRequest", &(request,))
        .await
        .map(|_| ())
        .map_err(|e| error_name(&e))
}

/// Announces a PIN for request `request` and sends it on the PIN socket at `socket`. A refused
/// announcement sends nothing (`no_pin_is_sent_when_the_agent_refuses_the_announcement`).
///
/// # Errors
///
/// The Agent's error name, or `Refused` when the socket did not take the PIN; never the PIN.
pub(crate) async fn answer_with_pin(
    connection: &Connection,
    socket: &Path,
    request: u64,
    pin: &Zeroizing<Vec<u8>>,
) -> Result<(), String> {
    call(connection, "ExpectPasskeyPin", &(request,))
        .await
        .map_err(|e| error_name(&e))?;
    if send_pin(socket, pin)? {
        Ok(())
    } else {
        Err("Refused".to_string())
    }
}

/// Runs `work` on a connection to the system bus, on this thread.
fn on_system_bus<T>(work: impl AsyncFnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
    futures_lite::future::block_on(async {
        let connection = Connection::system().await.map_err(|e| error_name(&e))?;
        work(&connection).await
    })
}

impl PasskeyRequest {
    /// Asks the Agent which request the window must show.
    pub fn load(self: Pin<&mut Self>) {
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let found = on_system_bus(async |connection| waiting(connection).await);
            let _ = qt.queue(move |mut object| {
                let (request, website, phase) = match found {
                    Ok((request, website)) => (Some(request), website, "waiting"),
                    Err(_) => (None, String::new(), "failed"),
                };
                object.as_mut().rust_mut().get_mut().request = request;
                object.as_mut().set_website(QString::from(&website));
                object.as_mut().set_phase(QString::from(phase));
            });
        });
    }

    /// Asks which methods can answer the shown request now, for `fingerprint` and `pin`.
    pub fn ask_methods(self: Pin<&mut Self>) {
        let Some(request) = self.rust().request else {
            return;
        };
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let (fingerprint, pin) =
                on_system_bus(async |connection| Ok(methods(connection, request).await))
                    .unwrap_or_default();
            let _ = qt.queue(move |mut object| {
                object.as_mut().set_fingerprint(fingerprint);
                object.as_mut().set_pin(pin);
            });
        });
    }

    /// Says that the person refused the shown request; `phase` becomes `refused`.
    pub fn refuse(self: Pin<&mut Self>) {
        self.answer("refused", |request| {
            on_system_bus(async |connection| refuse_request(connection, request).await)
        });
    }

    /// Sends the PIN the person typed for the shown request; `phase` becomes `sent`.
    pub fn send_pin(self: Pin<&mut Self>, pin: &QString) {
        let pin = Zeroizing::new(pin.to_string().into_bytes());
        self.answer("sent", move |request| {
            on_system_bus(async |connection| {
                answer_with_pin(connection, Path::new(PIN_SOCKET), request, &pin).await
            })
        });
    }

    /// Runs `work` for the shown request on a thread of its own: `phase` is `sending` meanwhile,
    /// then `done`, or `failed`. Without a shown request nothing is sent.
    fn answer(
        mut self: Pin<&mut Self>,
        done: &'static str,
        work: impl FnOnce(u64) -> Result<(), String> + Send + 'static,
    ) {
        let Some(request) = self.rust().request else {
            self.set_phase(QString::from("failed"));
            return;
        };
        self.as_mut().set_phase(QString::from("sending"));
        let qt = self.qt_thread();
        std::thread::spawn(move || {
            let phase = if work(request).is_ok() {
                done
            } else {
                "failed"
            };
            let _ = qt.queue(move |object| object.set_phase(QString::from(phase)));
        });
    }
}

#[cfg(test)]
mod tests;
