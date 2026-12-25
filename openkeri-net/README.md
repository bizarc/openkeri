# openkeri-net

Transport for [`openkeri`](https://crates.io/crates/openkeri): KERI
messages over HTTP, HTTPS and TCP.

The core crate gives what to send and what an answer means, and opens no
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
  Both hand what arrives to a `Handler`, on the runtime's threads for
  blocking work, so one that waits on a lock or on a key held elsewhere
  (`openkeri::keys::Sign`) does not hold up other connections.
- **Hosts.** `Host` puts a party of the core crate behind a server, with
  a store behind the party: what a request changed is written, in one
  batch, before its answer goes out. `WitnessHost`, `WatcherHost`,
  `ObserverHost` and `RegistrarHost` are the hosts of a witness, a
  watcher, a registrar or observer of credential registries, and a ledger
  registrar, which writes to any `openkeri::ledger::Ledger` and signs its
  answers about it. `Client::ledger` asks a registrar what its ledger
  holds for an event and takes only an answer the registrar signed. A witness host passes its
  receipts to the other witnesses of an event after each request that
  brought it one.
- **The mailbox.** A mailbox query is answered with what the mailbox
  holds, and its connection is kept open and sent what arrives, for
  thirty seconds unless the host is told another time. `Client::mailbox`
  reads one, and `Client::key_state_by_mailbox` reads a key state the way
  a keripy witness gives it. `Client::mailbox_stream` asks for the
  messages as a plain stream, which holds those that are not text.
  `Host::trim` removes what the host no longer keeps, from the mailbox and
  from its store. `Client::deliver` sends a message to a recipient the way
  its records give: to its own endpoints, to its mailbox, or
  wrapped for one of its witnesses.
- **Duplicity.** `Client::duplicity` asks a watcher for the evidence it
  holds against an identifier.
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
  mailbox, and a message forwarded to a mailbox and read back. In the
  same job a credential goes each way between this crate and keripy's
  command line, and keripy's command line is run against this crate's
  witness.
- **Connections that stay open.** Each request opens a connection and
  closes it, a mailbox query's aside. HTTP/2 is not spoken.
- **TLS for TCP.** The `tcp` scheme is a plain stream, as keripy's is.
- **Limits by peer.** The limits below count connections, not who opened
  them: one peer may take every place. Limits by address, or by account,
  are for a proxy in front of the server.

## Limits

A slow, stalled or silent peer costs a server a bounded amount, and the
client gives up on one in a bounded time. `serve` and `tcp::serve` keep to
`LIMITS`; `serve_with` and `tcp::serve_with` take others (`Limits`).

| limit | unless told | when it is reached |
|---|---|---|
| a body or a stream (`MAX_BODY`) | 16 MiB | HTTP: `413`, before any of the body is read where its stated length is over. TCP: the connection is closed |
| connections at once (`connections`) | 1,024 | HTTP: `503` with `Retry-After: 1`, sent after the request's head, and the connection closed; at most 64 are answered so at once, and past that, or over HTTPS, the connection is closed unanswered. TCP: closed at once |
| a request's head (`head`) | 30 seconds | the connection is closed. The time runs from when it opens, or from when the last answer on it went out, so a connection kept open with nothing on it is closed too. It bounds a TLS handshake as well |
| a request's body (`body`) | 60 seconds | `408`, and the connection closed. Over TCP, a message that is not whole this long after its first byte (or after the message before it was taken) has its connection closed |
| a write (`send`) | 30 seconds | a peer that takes nothing of an answer for that long has its connection closed |
| nothing on a TCP connection (`idle`) | 5 minutes | the connection is closed |

A head over about 400 KiB, or with more than 100 fields, is answered
`431`; a body cut short or not well formed, `400`. At the most, the bodies
held take the count of connections times `MAX_BODY`: 16 GiB with the
defaults, so a host with less memory is given fewer connections. A server
that runs out of file descriptors does not stop: the connection waits in
the listener's backlog until one is free.

The client's `timeout` (thirty seconds unless set) bounds a whole request:
connecting, sending and the answer. An answer whose stated length is over `MAX_BODY`
is refused before it is read, and one cut short is an error, never a
shorter answer. `tcp::exchange` ends within its wait and three quiet
spells more (`tcp::QUIET`), or within `tcp::SEND` to connect and send
where it waits for no answer. An answer still arriving then, or cut by a
failed connection in the middle of a message, is an error. A connection
the other end closes ends the answer: a stream has no other end.

`tests/faults.rs` holds each of these to its limit, with slow clients,
requests and answers cut short, connections dropped, and bodies too large.

HTTPS uses `rustls` with its default cryptography, `aws-lc-rs`, which
compiles C code when the crate is built. A client trusts the roots of
Mozilla's program (`webpki-roots`) unless it is given others.
