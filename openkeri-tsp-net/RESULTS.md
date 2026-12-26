# Results: the exchange over the wire with tsp_sdk, and the rules of openkeri-tsp-net

What was checked in openkeri-tsp-net, with the command for each result and what the check does not show. 25
December 2026. These are the checks of the project itself, and not an independent audit.

The crate sends and receives a message of the Trust Spanning Protocol over TCP, TLS, HTTP and HTTPS. The
protocol's text defines no transport, so the forms on the wire are those of `tsp_sdk`, the protocol's
reference implementation ([the guide](README.md#where-the-forms-come-from)).

## The exchange with tsp_sdk

The `tsp` job of CI builds `tsp_sdk` (OpenWallet Foundation Labs) from commit `2b708069b7` with its own lock
file, with [`tools/tsp/wire.rs`](../tools/tsp/wire.rs) inside it as one of its examples. That program gives
messages to `tsp_sdk::transport::send_message` and takes them from `tsp_sdk::transport::receive_messages`.
This crate's test starts it once for each row. None of `tsp_sdk` is in this repository's lock files.

Five messages go each time: of 1 byte, 300 bytes, 70,000 bytes, 5 bytes and 1 MiB. Each side makes the same
bytes from a message's place and length, and compares what arrived with them, in order.

| What | Result | Command |
|---|---|---|
| `tsp_sdk` sends over `tcp`, and this crate receives | the five messages arrive whole and in order | `cargo test -p openkeri-tsp-net --test tsp_sdk -- --ignored` (the `tsp` job) |
| `tsp_sdk` sends over `tls`, to a receiver of this crate that shows `tsp_sdk`'s test certificate | the same | the same |
| `tsp_sdk` posts over `http` to a receiver of this crate | the same, each with the path it was posted to | the same |
| `tsp_sdk` posts over `https` | the same | the same |
| This crate sends over `tcp`, and `tsp_sdk` receives | `tsp_sdk` takes the five messages whole and in order | the same |
| This crate sends over `tls`, and trusts `tsp_sdk`'s test authority | the same | the same |

**Result: each side took every message of the other, over each transport that both have a side for.** These
rows are from a run on macOS (Apple silicon) with `tsp_sdk` built there from that commit. The job repeats
the exchange on Linux (`ubuntu-latest`) on each change.

### Limits

- **This crate's `POST` and its subscription to events were not exchanged with `tsp_sdk`.** `tsp_sdk` has a
  client for each and no server: the server is that project's example intermediary, a program of its own
  with a store, which the job does not build. This crate's `POST` is checked byte by byte against a
  listener written in its tests. Its subscription is checked against a server written in its tests that
  sends events in the form the example intermediary's code writes: an id, and the message in unpadded
  URL-safe Base64 as the data.
- The messages of the exchange are bytes made for it, and not messages of the protocol. Those are exchanged
  with `tsp_sdk` by openkeri-tsp ([its results](../openkeri-tsp/RESULTS.md#the-exchange-with-tsp_sdk)), and
  one test here forms a relationship over this crate's own two ends.
- No message near the limit of 8 MiB is exchanged with `tsp_sdk`. The limit itself is checked by this
  crate's own tests.
- QUIC and WebSocket are not built, so nothing is exchanged over them.

## Each rule

**Result: each rule a peer is held to refuses a peer that breaks it.** The guide lists the rules
([What a peer is held to](README.md#what-a-peer-is-held-to)). The peer in each test is written in the test,
byte by byte.

| What | Command |
|---|---|
| 9 tests. An address: each scheme, the ports, an IPv6 host, and 24 addresses that are refused. TCP: the bytes a sender writes, many messages on a connection, the longest message and one byte more, a connection the peer closed, no one listening. A receiver: two frames in one write and one frame in three, a frame of no bytes, a frame too long, a message cut short in its length and in its bytes, and teardown. The limits: one connection more than allowed, a connection with nothing on it, a message that is not whole in time. TLS: a certificate the sender does not trust, a certificate for another name, bytes that are no TLS, a receiver with no certificate. HTTP and HTTPS: the request a sender writes, a status that is no success, another method, a body of no bytes, a body too long by its length and in chunks. A subscription: comments, other fields, each line ending, an event in two parts, an event given before, data that is no Base64 or of no bytes, an id that is no number, a stream that ends inside an event, the id the server is told, a server that answers with no events | `cargo test -p openkeri-tsp-net --test net` |
| 1 test with openkeri-tsp: two `did:peer:4` identifiers form a relationship and exchange a message each way, one receiving over TCP and the other over HTTPS, each sending to the address the other's document gives | `cargo test -p openkeri-tsp-net --test tsp` |
| 1 test inside the crate of unpadded URL-safe Base64: padding, the other alphabet, a length no encoding has and bits past the end are refused | `cargo test -p openkeri-tsp-net --lib` |
| The example of the guide, built and run | `cargo test -p openkeri-tsp-net --doc` |

## Generated inputs

**Result: whatever the bytes, nothing was read that was not sent, and what was written was read.**

| What | Command |
|---|---|
| 256 cases for each of six properties | `cargo test -p openkeri-tsp-net --test properties` |

- An address that is read has a host and a path of printable characters, and is written back as one that
  reads the same. An address made of good parts is read as those parts.
- Frames that were written are the frames read.
- Any bytes, and good frames cut short at any place, read as frames give a head of what was sent, frame for
  frame. With no fault all of it was read, and with one, what is left is no whole frame.
- Events that were written are the messages read, with their ids, under each line ending and however the
  stream is cut into pieces. Subscribed after an id, the events up to it are not given again.
- Any bytes read as events give the same however they are cut, no message of no bytes, and ids that only
  grow.

## Fuzzing

The fuzz target `tsp_wire` reads its input as one of three things a peer sends: an address, the frames of a
connection, or the events of a subscription. It stops on a panic, on an address that does not read back as
itself, on a frame read that was not sent, and on events that differ with where the stream is cut
([`fuzz/README.md`](../fuzz/README.md)). It reaches the parts that parse, apart from any connection: the
connections themselves, the timers and the TLS and HTTP libraries are not under it.

| What | Result | Command |
|---|---|---|
| The target on its seeds | pass | `cargo test --manifest-path fuzz/Cargo.toml` |

## Dependencies

openkeri-tsp-net depends on `openkeri` with no features, for its error type, and on `tokio`, `hyper`,
`hyper-util`, `http-body-util`, `tokio-rustls` and `webpki-roots`. It adds no crate to the lock file: each is
in the build of `openkeri-net` already, at the same version. It has no `unsafe` code and no build script.
openkeri-tsp does not depend on it, and has no network code.

## What was not checked

- No one outside the project has reviewed this crate.
- How it behaves under load: many connections at once, slow peers in number, or a long run. The limits are
  tested one at a time.
- Networks other than the loopback of one machine.
- The TLS and HTTP libraries themselves.
- Timing was not measured.
