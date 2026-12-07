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
//!   over TCP, each through a [`Handler`].
//! - [`WitnessHost`] and [`WatcherHost`] are handlers around the core crate's
//!   witness and watcher. A witness host gossips its receipts to the other
//!   witnesses after each request that brought it one.
//!
//! The HTTP requests are keripy's, as [`openkeri::http`] describes them.
//! What is not here: a mailbox, configuration, and a binary to run. A
//! deployable witness or watcher is a later row of the roadmap.

mod client;
mod clock;
mod host;
mod server;
pub mod tcp;

pub use client::Client;
pub use clock::now;
pub use host::{
    open_registrar, open_witness, Host, Ledger, ObserverHost, RegistrarHost, Service, Shelf,
    WatcherHost, WitnessHost, HOLD,
};
pub use server::{serve, Follow, Handler, BEAT};
pub use tokio_rustls::rustls;

use openkeri::error::Error;

/// The most bytes a body or a stream may hold: 16 MiB.
pub const MAX_BODY: usize = 16 * 1024 * 1024;

pub(crate) fn failed<T>(what: &str, error: impl std::fmt::Display) -> openkeri::Result<T> {
    Err(Error(format!("{what}: {error}")))
}
