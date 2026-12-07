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
- **Hosts.** `Host` puts a party of the core crate behind a server, with
  a store behind the party: what a request changed is written, in one
  batch, before its answer goes out. `WitnessHost`, `WatcherHost`,
  `ObserverHost` and `RegistrarHost` are the hosts of a witness, a
  watcher, a registrar or observer of credential registries, and a ledger
  registrar, which writes to a `Ledger`. A witness host passes its
  receipts to the other witnesses of an event after each request that
  brought it one.
- **The mailbox.** A mailbox query is answered with what the mailbox
  holds, and its connection is kept open and sent what arrives, for
  thirty seconds unless the host is told another time. `Client::mailbox`
  reads one, and `Client::key_state_by_mailbox` reads a key state the way
  a keripy witness gives it.
- **keripy's requests.** An event is posted as the body with its
  attachments in the `CESR-ATTACHMENT` header; `/receipts`, `/query` and
  `/oobi` are keripy's routes. `openkeri::http` lists them, with the three
  places where the choice is this crate's own.

## What is left out

- **A binary.** A host is a library value. The sibling crate
  `openkeri-serve` runs each from a configuration file.
- **keripy, checked.** CI runs this crate's client against one witness of
  keripy 1.3.6: its introduction, receipts for an inception, an
  interaction and a rotation over HTTP and for an inception over TCP, the
  log it replays, its receipt query, and a key state read from the
  mailbox. keripy's command line is run against this crate's witness in
  the same job.
- **Connections that stay open.** Each request opens a connection and
  closes it, a mailbox query's aside. HTTP/2 is not spoken.
- **TLS for TCP.** The `tcp` scheme is a plain stream, as keripy's is.

HTTPS uses `rustls` with its default cryptography, `aws-lc-rs`, which
compiles C code when the crate is built. A client trusts the roots of
Mozilla's program (`webpki-roots`) unless it is given others.
