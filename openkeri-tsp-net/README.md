# openkeri-tsp-net

Transports for the Trust Spanning Protocol: a message from one address to another over TCP,
TLS, HTTP and HTTPS, in the forms that `tsp_sdk`, the protocol's reference implementation,
reads and writes.

[`openkeri-tsp`](../openkeri-tsp/README.md) makes and opens the protocol's messages and has no
network code. This crate sends and receives them, on `tokio`, `hyper` and `rustls`. A message
is bytes here: nothing in this crate verifies or opens one.

```rust
use openkeri_tsp_net::{Arrival, Transport};

# fn main() -> Result<(), openkeri::Error> {
# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
let transport = Transport::new();

// Listen at an address of this machine. Port 0 asks the system for a free port.
let mut receiver = transport.receiver("tcp://127.0.0.1:0").await?;
let port = receiver.local().unwrap().port();

// Send to it. The connection is kept for the messages that follow.
let mut sender = transport.sender(&format!("tcp://127.0.0.1:{port}")).await?;
sender.send(b"a message of the protocol, as openkeri-tsp made it").await?;

match receiver.next().await {
    Some(Arrival::Message { bytes, .. }) => assert!(bytes.starts_with(b"a message")),
    other => panic!("{other:?}"),
}
# Ok(())
# })
# }
```

What arrives goes to `openkeri_tsp::Message::parse` and to a table of relationships, which
refuses what it should. The address of a `did:peer:4` is in its document, and
`openkeri_tsp::peer::endpoint` reads it.

## Where the forms come from

The protocol's text (Trust over IP, Release 1.0) defines no transport. Its section on
transports is informative. It names five operations between the protocol and whatever
delivers its messages, gives examples, and leaves each binding to companion documents, of
which none is published. So the forms on the wire here are `tsp_sdk`'s, read from its code
at commit `2b708069b7` and exchanged with it in CI:

| Address | A message on the wire |
|---|---|
| `tcp://host:port` | Four bytes of length, most significant first, then the message. A connection has as many as its sender writes. |
| `tls://host:port` | The same, inside TLS. |
| `http://host/path`, `https://host/path` | The body of a `POST` to the address. Any success status is success. |
| The same address, to receive from a server | A server-sent event. Its data is the message in unpadded URL-safe Base64, and its id is a number that grows. The subscriber names the last id it took in `Last-Event-ID`. |

The five operations of the text:

| The text | This crate |
|---|---|
| `TSP_TRANSPORT_SETUP` | `Transport::sender`, `Transport::receiver`, `Transport::subscribe` |
| `TSP_TRANSPORT_SEND` | `Sender::send` |
| `TSP_TRANSPORT_RECEIVE` | `Arrival::Message` from `Receiver::next` |
| `TSP_TRANSPORT_EVENT` | `Arrival::Event` from `Receiver::next` |
| `TSP_TRANSPORT_TEARDOWN` | `Sender::teardown`, `Receiver::teardown`, or dropping either |

## The three ways to receive

- **`Transport::receiver` at a `tcp` or `tls` address** listens there and gives each frame
  of each connection as a message.
- **`Transport::receiver` at an `http` or `https` address** listens there and gives the body
  of each `POST` as a message, with the path it was posted to. An intermediary reads the
  receiver's identifier from that path, as `tsp_sdk`'s example intermediary does
  (`/transport/{did}`).
- **`Transport::subscribe`** asks a server for its events, which is how an endpoint with no
  address of its own receives through an intermediary. When the server ends the stream the
  receiver gives `Event::Ended`, and the caller subscribes again with the id of the last
  message it took.

A receiver at a `tls` or `https` address shows a certificate, given with
`Transport::identity`. A sender trusts the certificate authorities of Mozilla's root program,
or those given to `Transport::with_roots` and no others.

## What a peer is held to

Each rule has a test in `tests/net.rs` with a peer that breaks it. A receiver reports each as
`Event::Dropped` and goes on serving its other connections.

| Part | Rule |
|---|---|
| Address | It is a URL of the scheme `tcp`, `tls`, `http` or `https`, with a host, in printable ASCII with no space. A `tcp` or `tls` address gives its port and has no path. A user, a password and a fragment are refused, and so is a host in brackets that is no IPv6 address. |
| Message | It has one byte or more, and 8 MiB at most, which is the longest frame `tsp_sdk` reads. Longer or empty, it is not sent. |
| Frame | Its length is 1 to 8 MiB. A frame of no bytes or a longer one ends the connection, and what follows on it is not read. |
| Connection | Over TCP and TLS a message is whole within the time limit, 60 seconds unless set, and a connection that ends inside a message is reported. One with nothing on it for the idle time, five minutes unless set, is closed, with no report. Over HTTP and HTTPS the head of a request arrives within the time limit, and so does its body. |
| Connections | A receiver serves 1,024 at once unless set. One more is closed at once and reported as `Event::Full`. |
| TLS | The handshake ends within the time limit. A sender refuses a certificate that its roots do not vouch for, or that is for another name. |
| `POST` | Another method is answered with 405. A body over 8 MiB is answered with 413, before it is read where it gives its length. A body of no bytes is answered with 400, and one that is not whole in time with 408. A message is answered with 200 once it is queued for the caller. |
| Subscription | The server answers with status 200 and the type `text/event-stream`. |
| Event | Its data is unpadded URL-safe Base64 of one byte or more. Other data is dropped and reported. An event whose id is not above the last one taken is passed over. A line, or the data of one event, longer than a message of 8 MiB in Base64 ends the subscription. |

## Where `tsp_sdk` and this crate differ

| What | `tsp_sdk` | This crate |
|---|---|---|
| An event whose data is not Base64 | taken as the raw text | dropped and reported |
| A stream of events that ends | subscribes again by itself | gives `Event::Ended`, and the caller subscribes again |
| A frame of no bytes | given as a message of no bytes | refused |
| The certificate of a `tls` receiver, and the authority a sender trusts | read from files named in the environment | given to `Transport` |
| A `tcp` or `tls` connection of a sender | kept in a table of the process, by address | kept in the `Sender` |

## What is not built

- **QUIC and WebSocket**, which `tsp_sdk` also has.
- **Serving events.** A server that keeps messages for its subscribers and gives them as
  events is the part of an intermediary. This crate subscribes to one and is not one.
  `tsp_sdk` has no such server either: it is in that project's example programs.
- **The acknowledgement** `tsp_sdk` posts to its example intermediary (`/ack/{did}`).
- **Resolving an identifier to its address**, but for the address in a `did:peer:4`.
- **Delivery.** `Sender::send` succeeds when the transport took the message. Whether the
  receiver of the message took it is a matter for the protocol above. A message whose
  connection failed while it was written is written again on a new connection, so a peer
  may get it twice.

## Results

[`RESULTS.md`](RESULTS.md) has what was tested and what the tests do not show: an exchange
over the wire with `tsp_sdk` in CI, a test of each rule, generated inputs and a fuzz target.

## License

Apache-2.0.
