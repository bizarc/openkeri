# openkeri-json

[`openkeri`](https://crates.io/crates/openkeri) and its sibling crates as one
function over JSON, for a host that is not Rust. `call` takes the name of an
operation and its arguments, and answers `{"ok":true,...}` or
`{"ok":false,"error":"..."}`.

```rust
let answer = openkeri_json::call(
    "webs.parse",
    r#"{"did":"did:webs:example.com:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP"}"#,
);
assert!(answer.contains(r#""document_url":"https://example.com/EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP/did.json""#));
```

The operations are those of
[`openkeri::api`](https://docs.rs/openkeri/latest/openkeri/api/), and the ones
made from the sibling crates:

- **did:webs**, from [`openkeri-webs`](../openkeri-webs/README.md): `webs.parse`,
  `webs.did`, `webs.schema`, `webs.designate`, `webs.designated`,
  `webs.document`, `webs.publish`, `webs.resolve`, `webs.to_web` and
  `webs.to_webs`.
- **The Trust Spanning Protocol**, from [`openkeri-tsp`](../openkeri-tsp/README.md):
  `tsp.vid`, `tsp.peer` and `tsp.keys` for identifiers and their keys;
  `tsp.seal`, `tsp.sign`, `tsp.padding` and `tsp.decline` to make a message;
  `tsp.read` and `tsp.open` to read one; and the operations of a table of
  relationships, whose names start with `tsp.table.`.

[The documentation of the crate](https://docs.rs/openkeri-json) lists the
arguments and the answer of each.

An operation whose name starts with `webs.` or `tsp.` is answered in this crate. Every
other operation goes to `openkeri::api::call` as it came, so its answer is the
same text. The crate has no unsafe code, opens no connection and reads no file.

## Who uses it

- [`openkeri-c`](../openkeri-c/README.md) is this function for C: a shared
  library, a static library and a header. The packages for Python, Swift, and
  Kotlin and Java hold that library.
- The package for Node holds the WebAssembly build of this crate.

A program in Rust has no need of it: `openkeri`, `openkeri-webs` and
`openkeri-tsp` have the same operations as functions with types.

## A did:webs, from a party to its two files

A controller's party gives what the operations read: `party.log` gives a key
event log or the events of a registry, and `party.replies` gives the signed
replies behind the services of an identifier.

1. `webs.did` writes the identifier from the host and the KERI identifier.
2. `webs.designate` makes the designated aliases credential for the `did:webs`
   and its `did:web` form. `issue` makes the issuance event for the issuer's
   registry, and an interaction event of the issuer anchors it.
3. `webs.publish` takes the `stream` (the logs, the replies and the registry's
   events) and the `credentials`, verifies them as a resolver does, and answers
   `did_json` and `keri_cesr`. The host serves the two files.
4. `webs.resolve` takes the two files as a resolver fetched them, and answers the
   result of DID Resolution.

`packages/cases.json` holds these calls with their answers.

## The Trust Spanning Protocol, from keys to a message

A message is bytes here. The host sends and receives them.

1. `tsp.peer` makes a `did:peer:4` from a signing key, an X25519 key
   (`hpke.key`) and the address of an endpoint. `tsp.keys` gives the keys of an
   identifier as others know them: of a `did:peer:4` from its long form, and of
   a KERI identifier from its key event log.
2. `tsp.table.open` opens a table of relationships. `tsp.table.invite` makes
   the invite, and the other side's `tsp.table.receive` takes it and answers
   with the event `invited`. Its `tsp.table.accept` makes the accept.
3. `tsp.table.seal` makes an application message once our invite is out, and
   `tsp.table.receive` gives its `body` where the sender's invite was taken.
4. `tsp.table.export` gives the records of the table, and `tsp.table.open` reads
   them back, so the relationships outlast the program.

`tsp.read` gives the sender and the receiver that a message names, for the host
to find the sender's keys by. `tsp.seal`, `tsp.sign` and `tsp.open` make and
open a message with no table, and hold it to no relationship. A referral, a
nested relationship and a route through intermediaries each have their
operations: the documentation of the crate lists them.

The keys stay with the host. An operation that signs takes the seeds in its
arguments, one that opens a cipher takes the private key, and a table keeps
neither.

## Build to WebAssembly

```sh
cargo build --release --target wasm32-unknown-unknown -p openkeri-json --features wasm
```

The feature `wasm` exports `call` with `wasm-bindgen`.

## Limits

- The interface is version 0: an operation may change with a minor release, and
  the notes of that release list the change.
- The network crates (`openkeri-webs-net`, `openkeri-tsp-net`) and the commands
  of `openkeri-serve` are not operations here: a host fetches and serves the
  files, and sends and receives the messages, itself.
- A table of relationships belongs to the thread that opened it, as a party
  does. The message inside a nested message waits in the table and is not in
  its records.
- Each operation that seals draws its random bytes from the operating system,
  so no sealed message is made again from given bytes through this interface.
- The experiment with post-quantum keys in `openkeri-tsp` is not built here.
- A party is not reached from the `webs.` operations. The host passes the
  streams a party gives.

What was checked: [`RESULTS.md`](RESULTS.md).

## License

Licensed Apache-2.0.
