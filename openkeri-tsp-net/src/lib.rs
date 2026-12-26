//! Transports for the Trust Spanning Protocol: a message, as bytes, from one address to
//! another over TCP, TLS, HTTP and HTTPS.
//!
//! The protocol's text (Trust over IP, Release 1.0) defines no transport. Its section on
//! transports is informative: it names five operations between the protocol and whatever
//! delivers its messages, and leaves each binding to documents that do not exist yet. So the
//! forms on the wire here are those of `tsp_sdk`, the protocol's reference implementation,
//! read from its code at commit `2b708069b7`:
//!
//! | Address | A message on the wire |
//! |---|---|
//! | `tcp://host:port` | four bytes of length, most significant first, then the message; many on one connection |
//! | `tls://host:port` | the same, inside TLS |
//! | `http://…`, `https://…` | the body of a `POST` to the address |
//! | the same, to receive from a server | a server-sent event whose data is the message in unpadded URL-safe Base64, and whose id is a number that grows |
//!
//! The five operations of the text are these:
//!
//! | The text | Here |
//! |---|---|
//! | `TSP_TRANSPORT_SETUP` | [`Transport::sender`], [`Transport::receiver`], [`Transport::subscribe`] |
//! | `TSP_TRANSPORT_SEND` | [`Sender::send`] |
//! | `TSP_TRANSPORT_RECEIVE` | [`Arrival::Message`] from [`Receiver::next`] |
//! | `TSP_TRANSPORT_EVENT` | [`Arrival::Event`] from [`Receiver::next`] |
//! | `TSP_TRANSPORT_TEARDOWN` | [`Sender::teardown`], [`Receiver::teardown`], or dropping either |
//!
//! A message is bytes to this crate. Nothing here verifies or opens one: what arrives is
//! given to `openkeri-tsp`, whose table refuses what it should. The transport's own
//! encryption, where it has any, is apart from the protocol's.
//!
//! # What is not built
//!
//! QUIC and WebSocket, which `tsp_sdk` also has. Serving the events a subscriber reads: that
//! is the part of a server or an intermediary, which keeps messages for its clients.
//! Resolving an identifier to its address.

#![forbid(unsafe_code)]

/// The example of the guide, built and run as a test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Guide;

mod address;
mod frame;
mod http;

#[doc(hidden)]
pub mod parts;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use openkeri::{Error, Result};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};

pub use address::{Address, Scheme};
pub use tokio_rustls::rustls;

/// The most bytes of one message: 8 MiB. `tsp_sdk` reads no longer frame over TCP or TLS.
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;

pub(crate) fn failed<T>(what: &str, error: impl std::fmt::Display) -> Result<T> {
    Err(Error(format!("{what}: {error}")))
}

/// What a receiver keeps to, so that a slow, stalled or silent peer costs it a bounded
/// amount, and how long a sender waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most connections a receiver serves at once. One more is closed at once, and the
    /// receiver reports [`Event::Full`].
    pub connections: usize,
    /// How long a connection over TCP or TLS with nothing on it is kept open by a receiver.
    pub idle: Duration,
    /// How long a message may take from its first byte until it is whole, and a TLS
    /// handshake or the head of an HTTP request from when the connection opens.
    pub message: Duration,
    /// How long a sender waits for a connection, for a write to be taken, and for the
    /// answer to a `POST`.
    pub send: Duration,
}

/// The limits unless a transport is given others: 1,024 connections, five minutes of
/// nothing, sixty seconds for a message and thirty for a send.
pub const LIMITS: Limits = Limits {
    connections: 1024,
    idle: Duration::from_secs(300),
    message: Duration::from_secs(60),
    send: Duration::from_secs(30),
};

/// What sending and receiving are set up from: the certificate authorities trusted for
/// `tls` and `https`, the certificate a receiver shows, and the limits.
#[derive(Clone)]
pub struct Transport {
    pub(crate) client: Arc<ClientConfig>,
    pub(crate) server: Option<Arc<ServerConfig>>,
    pub(crate) limits: Limits,
}

impl Default for Transport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport {
    /// A transport that trusts the certificate authorities Mozilla's root program trusts.
    pub fn new() -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(roots)
    }

    /// A transport that trusts these roots and no others for `tls` and `https`.
    pub fn with_roots(roots: RootCertStore) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            client: Arc::new(client),
            server: None,
            limits: LIMITS,
        }
    }

    /// The same transport with the certificate chain and the key a receiver shows at a
    /// `tls` or `https` address.
    pub fn identity(
        mut self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, key);
        match server {
            Ok(server) => self.server = Some(Arc::new(server)),
            Err(e) => return failed("the certificate and its key are not usable", e),
        }
        Ok(self)
    }

    /// The same transport with other limits.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets up sending to `address`. Over `tcp` and `tls` the connection is opened now and
    /// kept for every message. Over `http` and `https` nothing is opened until a message is
    /// sent, and each message has a connection of its own.
    pub async fn sender(&self, address: &str) -> Result<Sender> {
        let address = Address::parse(address)?;
        let mut sender = Sender {
            transport: self.clone(),
            address,
            stream: None,
        };
        if matches!(sender.address.scheme, Scheme::Tcp | Scheme::Tls) {
            sender.stream = Some(frame::connect(&sender.transport, &sender.address).await?);
        }
        Ok(sender)
    }

    /// Sets up receiving at `address`, an address of this machine: listens there, and gives
    /// each message that arrives. Port 0 asks the system for a free port, which
    /// [`Receiver::local`] then names. Over `http` and `https` a message is the body of a
    /// `POST`, to any path, and the path is given with it.
    ///
    /// At a `tls` or `https` address the transport needs an [`identity`](Self::identity).
    pub async fn receiver(&self, address: &str) -> Result<Receiver> {
        let address = Address::parse(address)?;
        let secure = matches!(address.scheme, Scheme::Tls | Scheme::Https);
        let acceptor =
            match (secure, &self.server) {
                (false, _) => None,
                (true, Some(server)) => Some(tokio_rustls::TlsAcceptor::from(server.clone())),
                (true, None) => return failed(
                    "a receiver at this address shows a certificate, and the transport has none",
                    address.scheme.name(),
                ),
            };
        let listener =
            match tokio::net::TcpListener::bind((address.host.as_str(), address.port)).await {
                Ok(listener) => listener,
                Err(e) => return failed("the address cannot be listened at", e),
            };
        let local = match listener.local_addr() {
            Ok(local) => local,
            Err(e) => return failed("the listener has no address", e),
        };
        let (arrived, arrivals) = mpsc::channel(64);
        let limits = self.limits;
        let task = match address.scheme {
            Scheme::Tcp | Scheme::Tls => {
                tokio::spawn(frame::listen(listener, acceptor, limits, arrived))
            }
            Scheme::Http | Scheme::Https => {
                tokio::spawn(http::listen(listener, acceptor, limits, arrived))
            }
        };
        Ok(Receiver {
            arrivals,
            local: Some(local),
            task,
        })
    }

    /// Sets up receiving from a server at `address`, an `http` or `https` address: asks it
    /// for its events, and gives the message of each. `after` is the id of the last event
    /// already taken, which the server is told, and an event with that id or a lower one is
    /// not given again.
    ///
    /// When the server ends the stream the receiver gives [`Event::Ended`] and then
    /// nothing. To go on, subscribe again with the id of the last message that was given.
    pub async fn subscribe(&self, address: &str, after: Option<u64>) -> Result<Receiver> {
        let address = Address::parse(address)?;
        if !matches!(address.scheme, Scheme::Http | Scheme::Https) {
            return failed(
                "events are asked for over http or https, not",
                address.scheme.name(),
            );
        }
        let (arrived, arrivals) = mpsc::channel(64);
        let events = http::subscribe(self, &address, after).await?;
        let task = tokio::spawn(http::read_events(events, address, after, arrived));
        Ok(Receiver {
            arrivals,
            local: None,
            task,
        })
    }
}

/// What a receiver gives: a message, or something the transport reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Arrival {
    /// A message, as its bytes. Nothing of it is verified.
    Message {
        bytes: Vec<u8>,
        /// The peer's address and port. From a subscription, the server's address.
        peer: String,
        /// Over `http` and `https`: the path it was posted to, with the query.
        path: Option<String>,
        /// From a subscription: the id of its event.
        id: Option<u64>,
    },
    /// Something the transport reports. The receiver goes on after it, but for
    /// [`Event::Ended`].
    Event(Event),
}

/// What a transport reports besides messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A connection, a request or an event was dropped for a fault of the peer's: a frame
    /// too long or of no bytes, a message cut short, a handshake that failed, data that is
    /// not Base64.
    Dropped { peer: String, why: String },
    /// A connection was closed unserved: the receiver has as many as its limit allows.
    Full { peer: String },
    /// A subscription ended: the server closed the stream, or it failed.
    Ended { why: String },
}

/// The sending side of an address, from [`Transport::sender`].
pub struct Sender {
    transport: Transport,
    address: Address,
    stream: Option<frame::Stream>,
}

impl Sender {
    /// The address messages go to.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Sends one message. Over `tcp` and `tls`, a connection the peer has closed is opened
    /// again, once. Success means the transport took the message, and over `http` and
    /// `https` that the server answered with a success status. It does not mean that the
    /// receiver of the message took it.
    ///
    /// A message whose connection failed while it was written is written again on a new
    /// one, so the peer may get it twice. The protocol's table gives the same answer to a
    /// second copy as to the first.
    pub async fn send(&mut self, message: &[u8]) -> Result<()> {
        if message.is_empty() {
            return failed("a message has bytes", "this one has none");
        }
        if message.len() > MAX_MESSAGE {
            return failed("a message is longer than is sent", message.len());
        }
        match self.address.scheme {
            Scheme::Http | Scheme::Https => {
                http::post(&self.transport, &self.address, message).await
            }
            Scheme::Tcp | Scheme::Tls => {
                frame::send(&self.transport, &self.address, &mut self.stream, message).await
            }
        }
    }

    /// Closes what sending opened.
    pub async fn teardown(mut self) {
        if let Some(stream) = self.stream.take() {
            stream.close().await;
        }
    }
}

/// The receiving side of an address, from [`Transport::receiver`] or
/// [`Transport::subscribe`]. Dropping it closes the listener and every connection.
pub struct Receiver {
    arrivals: mpsc::Receiver<Arrival>,
    local: Option<SocketAddr>,
    task: JoinHandle<()>,
}

impl Receiver {
    /// The next message or event. `None` once the receiver has ended.
    pub async fn next(&mut self) -> Option<Arrival> {
        self.arrivals.recv().await
    }

    /// The address listened at. `None` for a subscription.
    pub fn local(&self) -> Option<SocketAddr> {
        self.local
    }

    /// Closes the listener and every connection, or ends the subscription.
    pub fn teardown(self) {}
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}
