//! The runner's [`Agent`] on the system bus: the four `Ctap` members of
//! `io.github.LinuxHello.Agent1`, called on the helper's own connection (ADR-0033, decision 6;
//! #576).
//!
//! C4 component: `ctapTranslator`
//!
//! In plain words: each key's runner calls the Agent from a thread of its own and waits for the
//! answer, so the calls here block (`block_on`). They use the helper's one bus connection, the same that serves
//! `Ctap1`. Any D-Bus error, of the bus or of the Agent, is [`CallFailed`], which the runner turns
//! into `0x7F` for the browser; the helper never makes up an answer.

use std::collections::HashMap;

use linuxhello_dbus::{
    AGENT_BUS_NAME, AGENT_INTERFACE, AGENT_OBJECT_PATH, METHOD_CTAP_CANCEL,
    METHOD_CTAP_GET_ASSERTION, METHOD_CTAP_GET_INFO, METHOD_CTAP_MAKE_CREDENTIAL,
};
use zbus::OwnedVariant;

use crate::ctap2::Params;
use crate::runner::{Agent, CallFailed};

/// The answer of `CtapMakeCredential` and `CtapGetAssertion`: the CTAP2 status byte and the
/// answer's fields.
type Answer = (u8, HashMap<String, OwnedVariant>);

/// The Agent on the bus, over the helper's own connection. Each call blocks the runner's thread
/// until the answer comes; the connection's own executor thread does the bus work meanwhile.
pub struct BusAgent {
    /// The helper's connection.
    connection: zbus::Connection,
}

impl BusAgent {
    /// The Agent as reached over `connection`.
    #[must_use]
    pub fn new(connection: &zbus::Connection) -> Self {
        Self {
            connection: connection.clone(),
        }
    }

    /// The Agent's reply to a call, or [`CallFailed`] for any error of the bus or the Agent.
    fn reply(
        call: impl std::future::Future<Output = zbus::Result<zbus::Message>>,
    ) -> Result<zbus::Message, CallFailed> {
        futures_lite::future::block_on(call).map_err(|_| CallFailed)
    }
}

impl Agent for BusAgent {
    fn get_info(&self, uid: u32) -> Result<HashMap<String, OwnedVariant>, CallFailed> {
        let reply = Self::reply(self.connection.call_method(
            Some(AGENT_BUS_NAME),
            AGENT_OBJECT_PATH,
            Some(AGENT_INTERFACE),
            METHOD_CTAP_GET_INFO,
            &(uid,),
        ))?;
        reply.body().deserialize().map_err(|_| CallFailed)
    }

    fn make_credential(
        &self,
        uid: u32,
        request: u32,
        params: &Params,
    ) -> Result<Answer, CallFailed> {
        let reply = Self::reply(self.connection.call_method(
            Some(AGENT_BUS_NAME),
            AGENT_OBJECT_PATH,
            Some(AGENT_INTERFACE),
            METHOD_CTAP_MAKE_CREDENTIAL,
            &(uid, request, params),
        ))?;
        reply.body().deserialize().map_err(|_| CallFailed)
    }

    fn get_assertion(&self, uid: u32, request: u32, params: &Params) -> Result<Answer, CallFailed> {
        let reply = Self::reply(self.connection.call_method(
            Some(AGENT_BUS_NAME),
            AGENT_OBJECT_PATH,
            Some(AGENT_INTERFACE),
            METHOD_CTAP_GET_ASSERTION,
            &(uid, request, params),
        ))?;
        reply.body().deserialize().map_err(|_| CallFailed)
    }

    fn cancel(&self, uid: u32, request: u32) {
        // The runner does not wait for a cancel's result; an error changes nothing here.
        let _ = Self::reply(self.connection.call_method(
            Some(AGENT_BUS_NAME),
            AGENT_OBJECT_PATH,
            Some(AGENT_INTERFACE),
            METHOD_CTAP_CANCEL,
            &(uid, request),
        ));
    }
}
