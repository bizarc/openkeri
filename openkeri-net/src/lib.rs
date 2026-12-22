//! Transport for [`openkeri`]: the messages its state machines give as data,
//! carried over HTTP, HTTPS and TCP.
//!
//! The core crate says what to send and what an answer means, and opens no
//! connection. This crate opens them:
//!
//! - [`Client`] sends a message to an endpoint, fetches an introduction and
//!   takes in what comes back verified, makes the round-robin visits to a
//!   controller's witnesses, and asks a witness or a watcher for a log, for
//!   receipts or for a key state.
//! - [`serve`] answers HTTP and HTTPS requests, and [`tcp::serve`] a stream
//!   over TCP, each through a [`Handler`], within [`Limits`]: a count of
//!   connections, and a time for each part of a request, so that a slow,
//!   stalled or silent peer costs a server a bounded amount.
//! - [`Host`] puts a party of the core crate behind a server with a store
//!   behind the party: what a request changed is written before its answer
//!   goes out. [`WitnessHost`], [`WatcherHost`], [`ObserverHost`] and
//!   [`RegistrarHost`] are the hosts of a witness, a watcher, a registrar or
//!   observer of credential registries, and a ledger registrar. A witness
//!   host gossips its receipts to the other witnesses after each request
//!   that brought it one.
//! - A mailbox query is answered with what the mailbox holds and its
//!   connection kept open for what arrives later; [`Client::mailbox`] reads
//!   one.
//!
//! The HTTP requests are keripy's, as [`openkeri::http`] describes them.
//! What is not here: configuration, and a binary to run. The sibling crate
//! `openkeri-serve` has both.

#![forbid(unsafe_code)]

mod client;
mod clock;
mod host;
mod limits;
mod server;
pub mod tcp;

pub use client::Client;
pub use clock::now;
#[cfg(feature = "codes")]
pub use host::AdmissionHost;
pub use host::{
    ledger_answer, open_registrar, open_registrar_through, Host, ObserverHost, RegistrarHost,
    Service, Shelf, WatcherHost, WitnessHost, HOLD, LEDGER_SIGNATURE,
};
pub use limits::{Limits, LIMITS};
pub use server::{serve, serve_with, Follow, Handler, BEAT};
pub use tokio_rustls::rustls;

use openkeri::error::Error;

/// The most bytes a body or a stream may hold: 16 MiB.
pub const MAX_BODY: usize = 16 * 1024 * 1024;

pub(crate) fn failed<T>(what: &str, error: impl std::fmt::Display) -> openkeri::Result<T> {
    Err(Error(format!("{what}: {error}")))
}
