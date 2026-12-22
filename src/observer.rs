//! What a registrar and an observer of credential registries hold: key event
//! logs and the registries they anchor.
//!
//! A registrar publishes a registry for its issuer, and an observer keeps a
//! copy for verifiers, so that checking a credential's state does not reach
//! the issuer. The two hold the same thing and answer the same questions.
//! They differ in where the events come from: the issuer sends them to a
//! registrar, and an observer fetches them from a registrar or from another
//! observer. Neither is trusted for what it serves: every registry event
//! counts only when the issuer's key event log anchors it, and a verifier
//! that takes the events in checks that again.
//!
//! Both registries are held: keripy's version 1 registry ([`crate::tel`]),
//! whose events travel as messages, and the registry of the ACDC
//! specification ([`crate::registry`]), whose events travel as a stream of
//! their bodies.

use crate::error::{err, Result};
use crate::event::Message;
use crate::kel::Log;
use crate::registry::{self, Transaction};
use crate::store::{Change, Persist, Saved, Store};
use crate::stream::{self, Frame};
use crate::tel::{self, Outcome};

/// The events of keripy's version 1 registry.
pub fn is_registry_event(ilk: &str) -> bool {
    matches!(ilk, "vcp" | "vrt" | "iss" | "rev" | "bis" | "brv")
}

/// The logs and registries a registrar or an observer holds.
#[derive(Debug, Clone, Default)]
pub struct Observer {
    pub log: Log,
    pub tel: tel::Registries,
    pub registries: registry::Registries,
}

impl Observer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes an event of keripy's registry. One that waits for its anchor, its backers'
    /// signatures or the event before it is held and tried again.
    pub fn take(&mut self, message: Message) -> Result<Outcome> {
        self.tel.receive(message, &self.log)
    }

    /// Tries the registry events that wait, after the logs grew.
    pub fn retry(&mut self) {
        self.tel.retry(&self.log);
    }

    /// Takes a stream of events of the specification's registry, in order, and gives their
    /// count. Each must be anchored by its issuer's log as held, by a seal of its own or under
    /// a Merkle root that a proof handed over before ([`Observer::take_proofs`]) gives; the
    /// first that is not stops the stream, and those before it stay.
    pub fn take_stream(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut taken = 0;
        for frame in stream::frames(bytes)? {
            let Frame::Message(body) = frame else {
                return err("a stream of registry events holds the events and nothing else");
            };
            let kind = body.version.kind;
            let event = Transaction::from_bytes(kind, &body.bytes)?;
            self.registries.process(event, &self.log)?;
            taken += 1;
        }
        Ok(taken)
    }

    /// The events of a registry of keripy's kind as a stream to send: its management events,
    /// then one credential's, or every credential's where none is named.
    pub fn replay(&self, registry: &str, credential: Option<&str>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for message in self.tel.replay(registry, credential, &self.log)? {
            out.extend(message.encode_bytes()?);
        }
        Ok(out)
    }

    /// The events of a registry of the specification as a stream to send. An event taken in
    /// under a Merkle root is sent like any other; its proof travels beside the stream
    /// ([`Observer::proofs`]), and a reader takes the proofs in first.
    pub fn stream(&self, rd: &str) -> Result<Option<Vec<u8>>> {
        let Some(held) = self.registries.registry(rd)? else {
            return Ok(None);
        };
        let mut out = Vec::new();
        for event in held.events() {
            out.extend(&event?.raw);
        }
        Ok(Some(out))
    }

    /// The proofs of a registry's events that were taken in under a Merkle root, as JSON to
    /// send beside the stream: each under its event's sequence number in hex.
    pub fn proofs(&self, rd: &str) -> Result<Option<Vec<u8>>> {
        match self.registries.registry(rd)? {
            Some(held) => Ok(Some(held.proofs()?.to_string().into_bytes())),
            None => Ok(None),
        }
    }

    /// Takes the proofs of a registry's events, as [`Observer::proofs`] gives them, ahead of
    /// the stream of the events, and gives how many it holds of them.
    pub fn take_proofs(&mut self, rd: &str, bytes: &[u8]) -> Result<usize> {
        let proofs = serde_json::from_slice(bytes)
            .map_err(|e| crate::Error(format!("the proofs are not JSON: {e}")))?;
        self.registries.offer_proofs(rd, &proofs)
    }

    /// What a store holds: the logs, and the registries taken in again against them.
    pub fn open(store: &dyn Store) -> Result<Self> {
        Self::opened(store, Log::open(store)?)
    }

    /// The same, read through the store: at most `limit` key event logs in memory, and at most
    /// `limit` registries of each kind, with the latest events of each. The rest is read from
    /// the store when it is asked for ([`Log::open_through`]).
    pub fn open_through<S>(store: &S, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let log = Log::open_through(store, limit)?;
        let tel = tel::Registries::open_through(store, &log, limit)?;
        let registries = registry::Registries::open_through(store, &log, limit)?;
        Ok(Self {
            log,
            tel,
            registries,
        })
    }

    fn opened(store: &dyn Store, log: Log) -> Result<Self> {
        let tel = tel::Registries::open(store, &log)?;
        let registries = registry::Registries::open(store, &log)?;
        Ok(Self {
            log,
            tel,
            registries,
        })
    }
}

impl Persist for Observer {
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = self.log.changes(saved)?;
        changes.extend(self.tel.changes(saved)?);
        changes.extend(self.registries.changes(saved)?);
        Ok(changes)
    }
}
