# openkeri-net

Transport for [`openkeri`](https://crates.io/crates/openkeri): KERI
messages over HTTP, HTTPS and TCP.

The core crate says what to send and what an answer means, and opens no
connection. This crate opens them, on `tokio`, `hyper` and `rustls`.

```rust
use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::kel::{Log, Source};
use openkeri::witness::Promulgation;
use openkeri_net::Client;

let client = Client::new();
let (mut log, mut endpoints) = (Log::new(), Endpoints::new());

// An introduction is a URL. What comes back is verified before it is believed.
let oobi = Oobi::parse("https://witness.example/oobi")?;
client.introduce(&oobi, &mut log, &mut endpoints).await?;

// A controller sends its event to its witnesses and gathers their receipts.
let mut round = Promulgation::start(&mut log, event, Source::Local)?;
client.promulgate(&mut round, &mut log, &endpoints).await?;
assert!(round.witnessed());
```

- **A client.** It posts a message to an endpoint, sends a whole stream,
  fetches an introduction and follows it, makes the round-robin visits to
  a controller's witnesses, and asks a witness or a watcher for a log, for
  receipts or for a key state. Every answer is verified by the core crate
  before it is taken.
- **Servers.** `serve` answers HTTP, and HTTPS with a TLS configuration.
  `tcp::serve` takes a plain stream and answers on the same connection.
  Both hand what arrives to a `Handler`.
- **Hosts.** `WitnessHost` and `WatcherHost` are handlers around the core
  crate's witness and watcher. A witness host passes its receipts to the
  other witnesses of an event after each request that brought it one.
- **keripy's requests.** An event is posted as the body with its
  attachments in the `CESR-ATTACHMENT` header; `/receipts`, `/query` and
  `/oobi` are keripy's routes. `openkeri::http` lists them, with the three
  places where the choice is this crate's own.

## What is left out

- **A witness or watcher to deploy.** A host is a library value. A binary
  with a store behind it, configuration, and a rule for who may post an
  event for receipting is the next row of the roadmap. Until then every
  event that reaches a witness host's `/receipts`, or arrives over TCP, is
  receipted if it verifies.
- **A mailbox.** A query is answered in the response to the request that
  asked. Messages are not held for a party that is offline.
- **keripy, checked.** CI runs this crate's client against one witness of
  keripy 1.3.6: its introduction, receipts for an inception, an
  interaction and a rotation over HTTP and for an inception over TCP, the
  log it replays, and its receipt query. What is not checked is the other
  direction, a keripy client against this crate's servers, and a key
  state query, which keripy answers through a mailbox.
- **Connections that stay open.** Each request opens a connection and
  closes it. HTTP/2 is not spoken.
- **TLS for TCP.** The `tcp` scheme is a plain stream, as keripy's is.

HTTPS uses `rustls` with its default cryptography, `aws-lc-rs`, which
compiles C code when the crate is built. A client trusts the roots of
Mozilla's program (`webpki-roots`) unless it is given others.
