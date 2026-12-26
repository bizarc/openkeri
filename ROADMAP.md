# openkeri roadmap

The goal is a full implementation of KERI, CESR and ACDC. This file lists
the rows that take the crate there, in order. It lives with the crate so it
moves with the crate. A row is built one at a time, after a recommendation
is agreed.

Row K0 read the three specifications against the crate. Its result is
`CONFORMANCE.md` and the three tables in `conformance/`, one row per
requirement, each with the row below that builds it. The rows and their
order here follow that read.

## What "full" is measured against

- **The specifications**, as read on 6 December 2026. All three have
  "Specification Status: v1.1" and were last changed on 28 August 2026. The
  working group's repositories were renamed from `tswg-` to `kswg-`.

  | specification | address | source commit |
  |---|---|---|
  | KERI | `trustoverip.github.io/kswg-keri-specification` | `fbdd4a6` |
  | CESR | `trustoverip.github.io/kswg-cesr-specification` | `bad6edd` |
  | ACDC | `trustoverip.github.io/kswg-acdc-specification` | `f0bd097` |

- **keripy, where the specifications are silent.** The specifications
  describe the version 2 formats only. They leave the version 1 count codes
  to "the original reference implementation", and they do not define key
  state notices, multi-signature group coordination, the witness tally,
  most escrows, registries with backers, or the states of the credential
  exchange protocol. For each of those, keripy's behavior is the measure,
  and the row names it.
- **keripy's test vectors.** Release `v1.0.0` for the version 1 formats
  (in `tests/vectors/`). The version 2 formats are held to the examples of
  the KERI and ACDC specifications, also in `tests/vectors/`: row K4 was
  built against those and pinned no later keripy release. The vectors are
  text; keripy is not a dependency.
- **keripy itself, for transport and services.** CI installs keripy 1.3.6
  and runs it against the crate in both directions (rows K13 and K14).

## Where the crate stands

Rows K0 to K22 are built. The crate reads and writes both the version 1
practice of keripy and the version 2 formats of the specifications.
`CONFORMANCE.md` holds the count, and this table repeats it as of row K15.

| specification | requirements | done | partial | missing |
|---|---|---|---|---|
| KERI | 210 | 208 | 1 | 1 |
| CESR | 113 | 110 | 3 | 0 |
| ACDC | 167 | 165 | 0 | 0 |

Two ACDC requirements are out of scope and are counted in none of the three
columns. At row K0 the count of done rows was 75, 16 and 18.

## Rows

| row | builds | status |
|---|---|---|
| K0 | Read the three specifications clause by clause; write the conformance table; correct this roadmap | done |
| K1 | Rules the crate broke at the read. A witness must have a non-transferable key. An event that is read is held to the field set and field order. An edge is held to the default rule that the issuer of a credential is the recipient of the credential its edge names. An edge the crate cannot read is reported, not skipped. The credential an edge names is matched by its digest. Receipt messages (`rct`) are processed, not only written | built, with a test for each in `tests/k1.rs`; released in 0.2.0 |
| K2 | CESR framing complete. The size of every primitive and indexed code, so any of them is carried whether or not its algorithm is built. Both count code tables, chosen by the genus and version code: version 1.00 from keripy, version 2.00 from the specification. Both forms of the version string. Large counts. The binary domain. A stream reader for JSON, CBOR, MessagePack and CESR in one stream. Groups for transport and the Trust Spanning Protocol are framed and carried, not acted on | built, with tests in `tests/k2.rs`; released in 0.2.0 |
| K3 | Other algorithms behind the codes: keys, signatures and digests, and the encryption keys and ciphers. ECDSA on secp256k1 and secp256r1; the nine digest codes, in SAIDs, next-key commitments and identifiers; X25519 keys and sealed boxes. Ed448, X448 and the HPKE ciphers are carried and not computed | built, with tests in `tests/k3.rs`; released in 0.2.0. Row K15 built Ed448 keys and signatures, and row K24 the HPKE ciphers. The Ed448 seed and X448 stay carried: see "Waiting on others" |
| K4 | The version 2 formats. Key events with the version 2 fields. The ACDC 2.0 credential: the registry reference `rd`, the digest over the most compact form, the message type. The CESR-native serialization. The version 1 formats stay as a second reader and writer, for keripy's vectors and for existing logs | built, with tests in `tests/k4.rs` against the examples of the KERI and ACDC specifications; released in 0.2.0. The routed messages take their version 2 and native forms in K7, and the section messages, the registry messages and a list aggregate in K6 |
| K5 | The key event log complete. The first-seen number and replay. Every kind of seal. Nested weighted thresholds. Sequence numbers to 128 bits. Every configuration trait. Receipts from validators with rotating keys. The two escrows the specification asks for, and keripy's others. Recovery of a delegated identifier by its delegator. Local and remote events | built; released in 0.2.0 |
| K6 | ACDC complete, on the version 2 shape. Compact and partly disclosed forms. Each section by its own digest. Schema validation. Edge operators and edge groups. Selective disclosure and blinded attributes. Issuance with no registry. The registry the specification defines (`rip`, `upd`, `bup`) with blindable state. Bulk issuance. Nonces derived from a salt | built, with tests in `tests/k6.rs` against the examples of the ACDC specification; released in 0.2.0. The Merkle-root forms, which the specification makes optional, came with K11. In 0.9.4, a message holds the blinded blocks attached to it (`-a`, `-b`), reads and writes them, and `party.take` discloses those attached to a registry update, so a stream can hold an update with the blocks that open it; `Event::body` is public, to make a message of a registry event |
| K7 | Messages: query, reply, prod, bare, exchange and exchange transaction inception, with the acceptance rules for a reply. Endpoint and location records. Introductions by URL (OOBI) as data. Key state notices, from keripy | built, with tests in `tests/k7.rs` against the examples of the KERI specification; released in 0.2.0. A message that cannot be checked yet is given back to wait; the escrow that keeps it came with K15 |
| K8 | Protocols as state machines. The witness's part and witness agreement. The delegator's approval. Multi-signature group coordination, from keripy. The credential exchange protocol (IPEX), from keripy. Watchers, jurors and judges | built, with tests in `tests/k8.rs`; released in 0.2.0. Each protocol takes messages in and answers with what to do next; nothing is sent, and what to send is given as data. Receipts spread round-robin; gossip came with K13. A witness receipts a delegated event that lacks only its delegator's seal, since the delegator asks for the witnesses' signatures first In 0.9.3, a version 1 credential gives its rule section by the section's own `d`, so the grant of one with expanded rules answers an agree to its offer. |
| K9 | Backers. Registries with backers and registry rotation (`vcp` with backers, `vrt`, `bis`, `brv`), from keripy version 1 and the PTEL draft: the ACDC specification has neither. Ledger registrar backers for a key event log (`RB`, `NRB` and the registrar backer seal), from the KERI specification. **Built.** Registries: `tel` builds and reads `vcp` with backers, `vrt`, `bis`, `brv` and the four events that have a digest in `vi`; the backers' signatures are held to the threshold of the management event in force, an event that lacks them waits, and the place of the anchoring event is checked where the message has it. Key event logs: a registrar's anchoring on its ledger counts toward the backer threshold when the validator reports it (`Log::anchored_on_ledger`), and `registrar` holds the registrar's part, the seal that counts and the metadata in a `bar` message. The crate reads and writes no ledger: that is the caller's, or a sibling crate's | built; released in 0.2.0 |
| K10 | Key keeping: salt-derived key sequences and encryption at rest. **Built.** `keep` stretches an identifier's keys from a salt as keripy's key manager does (checked against keripy's keys), makes the keys of each inception and rotation, and holds every salt and seed as a cipher to one key pair, which a passcode can give. The operating system's randomness comes in through `getrandom`, behind the feature `entropy`. The keeper gives the form to store, and since K12 it writes that form to a store | built; released in 0.2.0 |
| K11 | The Merkle tree behind a Merkle tree root seal. The specifications leave the tree's construction to the seal's type and define none. **Built**, by the owner's decision of 7 December 2026: `merkle` holds the tree of RFC 6962 and RFC 9162 with the crate's digests, inclusion proofs, and a typed seal that names the construction (`YCTMTBAA`). A root stands in for a list in three places: the aggregate of a bulk-issued set, the aggregate section of a credential, and one seal for the events of many registries. A sparse tree is not built | built, with tests in `tests/merkle.rs` against the Certificate Transparency reference roots; released in 0.3.0 |

## Rows K12 to K15: storage, transport, services and the rest of the core

These rows came after K11, and each is built. K12, storage, came first, by
the owner's decision of 7 December 2026. K13, transport, K14, the services,
and K15, what rows K2 to K8 left in the core crate, were each built next at
the owner's word. Much of the work of K12 to K14 is in the sibling crates
`openkeri-store`, `openkeri-net` and `openkeri-serve`. The third column
names the conformance rows and the items of the README's "What is left
out" that the row closed.

| row | builds | closes | status |
|---|---|---|---|
| K12 | Storage. **Built.** `store` holds the trait (named tables of ordered keys, with all of a batch written or none), the store in memory, and `Stored`, which puts a state machine and a store together. The key event log, both kinds of registry, reply records, endpoints, exchanges, the credential exchange protocol, a juror's evidence, a group gathering, a keeper, and a witness, watcher and registrar through their logs each write what a change touched and open again from a store. On open every stored event, registry event, reply and exchange message is verified again as when it arrived; a juror's evidence and a keeper are taken as stored. The sibling crate `openkeri-store` is a database behind the trait, in one file, on `redb`. A state stays in memory where it was opened with `open`; row K20 reads it through its store | The decision of 6 December 2026 that this crate holds storage behind a trait. README: "Storing keys" | built, with tests in `tests/k12.rs`, in the tests of rows K5 to K9, and in `openkeri-store/tests`; released in 0.3.0, with `openkeri-store` first published as 0.1.0 |
| K13 | Transport. **Built.** In this crate, with no network code: `http` gives a message as an HTTP request and reads one back, in keripy's form (the event as the body, its attachments in the `CESR-ATTACHMENT` header), and holds what a witness and a watcher answer to each request: an event to receipt, receipts, a stream, queries for a log, for receipts and for a key state, and introduction requests. `Witness::gossip` gives the receipts a witness passes to the other witnesses, as data. `stream::cut` gives the place where a stream that is still arriving can be cut. The sibling crate `openkeri-net` sends these over HTTP, HTTPS and TCP, on `tokio`, `hyper` and `rustls`: a client that sends, fetches an introduction and takes it in verified, makes a controller's round-robin visits and asks for logs, receipts and key states; servers for HTTP, HTTPS and a TCP stream; and hosts that put a witness or a watcher behind a server, the witness gossiping after each request that brought it a receipt. The credential exchange travels as any message does, posted to `/`; a party that receives it while offline needs the mailbox of K14. A query is signed by its asker | KERI: "Dead-Attacks", the controller spreads each event widely enough (was partial, now done) | built, with tests in `tests/k13.rs` against keripy's requests and in `openkeri-net/tests` over loopback sockets; released in 0.3.0, with `openkeri-net` first published as 0.1.0. Its client is run against a keripy 1.3.6 witness in CI (`openkeri-net/tests/keripy.rs`); a keripy client is run against its servers since K14 |
| K14 | Runnable services. **Built.** The sibling crate `openkeri-serve` is one binary with a service for each: a witness, a watcher, a registrar and an observer of credential registries, and a ledger registrar. Each is a host of `openkeri-net` with a file of `openkeri-store` behind it, started from a JSON configuration; what a request changed is written before its answer goes out, and a service opens again from its file. A witness signs for an identifier that names it and, where its operator lists identifiers, only for those. With them, the mailbox, in this crate (`mailbox`): messages kept for a party that is offline and given to it when it asks, in keripy's form (the `/fwd` forwarding message, the signed `mbx` query, the answer as server-sent events on a connection kept open). A witness leaves its receipts in the controller's mailbox, and the answers to its queries. `observer` holds the logs and registries a registrar or an observer serves, and the ledger registrar writes through a trait to a ledger in a file | ACDC: "TEL Registrars and TEL Observers" (was missing, now done). README: "Registry services", "A mailbox" | built, with tests in `tests/k14.rs` and, over sockets, in `openkeri-serve/tests`; released in 0.4.0, with `openkeri-store` and `openkeri-net` published as 0.2.0 and `openkeri-serve` as 0.1.0. CI runs keripy 1.3.6's command line as a controller against this crate's witness, and reads a key state from a keripy witness's mailbox. Left then: a ledger with many writers behind the trait, which K18 settled as not this crate's to choose; duplicity reports from the watcher service were left here and built in K17 |
| K15 | The rows K2 to K8 left in the core crate. **Built.** For each, the row's evidence is read against the source first, since some name work a later row built. ACDC: reserved labels among a caller's own attributes; a stream of credentials read by version string; a credential without `t`, with a test; `t` in every message type; `rd` inside `A`, with a test; a schema whose compact variant is not first in `oneOf`; a schema with no `version`; `AVG` and `WAVG` over edges; references into a far credential by JSON Pointer or SAD path; the empty primitive `1AAP` in a blinded block; credentials in CBOR and MessagePack. CESR: a signed credential in a stream with attachments of its own; the `-c` group for typed and blinded media types; codes added by a minor version of a table; the annotation format. KERI: an escrow for routed messages (`routed::Escrow`). With them, by the owner's decision of 7 December 2026, Ed448 keys and signatures, on the crate `ed448-goldilocks-plus` behind the feature `ed448`; and the X25519 derivation checked against libsodium's conversion test | ACDC: 8 partial and 3 missing, all now done. CESR: 5 partial and 1 missing, now done; 3 stay partial under "Waiting on others". README: "CBOR and MessagePack credentials", "An escrow for routed messages", "Averages over edges" | built, with tests in `tests/k15.rs`; released in 0.5.0, with `openkeri-store` and `openkeri-net` published as 0.3.0 and `openkeri-serve` as 0.2.0 |

## What is not complete

Everything the crate still owes, and everything it carries without
computing. No row is open: K16, the JSON interface, K17, the limits of
the services, K18, registries and ledgers, K19, records as they change
and bodies that are not text, K20, a store that is read through and
secrets wiped from memory, K21, keripy's transaction state query and
the mailbox's waiting queries kept in the store, and K22, keys from a
passkey and the recovery code, were built at the owner's word. Each
conformance row that is still partial or missing is under "Waiting on
others". The README's "What is left out" lists the same owed work, and
after it the limits of what is built.

No ledger is owed. This crate is a library for other applications, and
the ledger a registrar anchors on is chosen by whoever builds one of
those: the crate gives the traits, the rules and the check (row K18).

| row | builds | closes | status |
|---|---|---|---|
| K16 | The JSON interface. **Built.** `api` exposes the modules built since K6: `schema`, `registry`, `bulk`, `salt`, `routed`, `bada`, `endpoint`, `notice`, `witness`, `delegation`, `group`, `ipex`, `watch`, `registrar`, `keep`, `namespace`, `merkle`, and the registry events with backers. The website's chapters 5 to 15 (under `site/`) state what the JSON interface exposes, so the row includes telling the site what changed, for those chapters to be rewritten with it. An operation that needs no state is given all it works on. A state machine sits behind a handle, by the owner's decision of 7 December 2026: `party.open` makes a controller, a witness, a watcher, a registrar or an observer, each later call names it, and `party.export` gives its records (the store of K12) for the host to keep and to open it from again. A party takes a stream and gives each message to the part its type names; a service answers a request as `http` defines; a controller has its keeper, its credentials and registries, the spreading of an event to its witnesses, a group gathering, the credential exchange and a juror. A mixed stream now holds the events of a registry of the specification | README: "The JSON interface" | built, with tests in `tests/k16.rs`; released in 0.5.1. It adds to the crate and breaks nothing, so the sibling crates keep their versions |
| K17 | The limits of the services. **Built.** A watcher holds a juror: each fork its log shows is kept as evidence in its store, `GET /duplicity?pre=` gives the evidence as a stream of pairs, and a watcher of `openkeri-serve` fetches its peers' copies of the logs it follows on each round, so a controller that showed two watchers two versions is found by both. A mailbox keeps when each message came and removes, oldest first, what is older than the host keeps and what a recipient holds beyond its share, from the store too; a place in a topic is never given twice. `openkeri-serve` sets both limits from its configuration, thirty days and ten megabytes unless told. A reader that sends `Accept` with a CESR type gets the messages as a plain stream, with its new places in the `Keri-Mailbox-Next` header, which holds a message that is not text; as server-sent events such a message is passed over. `mailbox::reach` gives the address for a message to a recipient, in keripy's order (its controller and agent endpoints and its mailboxes, each of them, or else one of its witnesses), and `Client::deliver` sends it so. A seal source triple on a credential, which is how keripy names the place where its issuance is anchored, authenticates the credential. The JSON interface has `party.trim` and `party.reach`. CI checks more against keripy 1.3.6: a message forwarded to a keripy witness's mailbox and read back; a credential keripy issued, verified from the stream it exports; a credential this crate issued, imported and listed by keripy; a delegated inception between two keripy controllers through this crate's witness and its mailbox; and a group of two formed the same way. | The limits "the mailbox" and "checks against keripy" of the README, and the duplicity reports the K14 status named | built, with tests in `tests/k17.rs` and `openkeri-serve/tests/k17.rs`; released as 0.5.2 of this crate, 0.3.1 of `openkeri-net` and 0.3.0 of `openkeri-serve`. keripy 1.3.6 ships no watcher, registrar or observer service, so those stay checked against this crate's own client. Found there and built in K18: a witness of this crate refused the registry events keripy sends to an issuer's witnesses |
| K18 | Registries and ledgers that check themselves. **Built.** The crate chooses no ledger, and defines what it asks of one: `ledger` holds the reading trait a validator uses and the writing trait a registrar uses, the rules an implementation keeps (an entry is found by its identifier, sequence number and digest; it is final, pending or absent; final stays final; anchoring twice writes once), a ledger in memory, and `ledger::check`, which tries any implementation against the rules and names the one it breaks. A registrar writes what it owes on any ledger (`Registrar::settle`) and owes an entry until the ledger holds it for good. A log lists the entries it waits on (`Log::wanted`), reads a ledger for them (`Log::read_ledger`) and counts a registrar only for a final entry. `openkeri-serve` keeps its ledger in a file as the reference implementation, which passes the check; its registrar signs each answer about its ledger with its own key, `Client::ledger` takes only a signed answer, and a watcher reads the registrars of the logs it follows on each round. A registry event of the ACDC specification that was anchored under a Merkle root travels with its proof: a registrar or an observer serves the proofs beside the stream, as JSON by sequence number, and an observer takes them in ahead of the events and serves them on. A witness takes the registry events of keripy's kind that an issuer sends it, holds each once the issuer's log anchors it, and answers keripy's requests for a registry. The JSON interface has `party.wanted`, `party.anchored`, `party.proofs`, and proofs as an argument of `party.take`. CI adds a keripy issuer whose only witness is this crate's: it creates a registry and issues a credential, and the witness serves the registry's events | The limits "Ledgers", "Registries with proofs" and "Registry events at a witness" of the README, and the ledger the K14 status left to the owner | built, with tests in `tests/k18.rs` and `openkeri-serve/tests/serve.rs`; version 0.6.0 of this crate and 0.4.0 of `openkeri-store`, `openkeri-net` and `openkeri-serve`, released on crates.io. The ledger traits moved from `openkeri-net` into this crate and a registrar host now takes the registrar's key, which is why the versions are not patch releases. Not built: keripy's query for a registry's state (`tsn`), and serving a blinded update's block. Row K21 built the first; the second is not owed, since the ACDC specification leaves unblinding to the discloser the issuer names |
| K19 | The JSON interface: records as they change, and bodies that are not text. **Built.** A party opened with `changes` keeps each write its calls make, a refused call's included, and `party.changes` gives those not yet given, in order: the table, the key and the value in Base64, and no value for a key removed. A host that applies them holds what `party.export` gives, and opens the party from that copy. Every argument and answer that holds a message, a stream, an event, a credential or a request's body is text where its bytes are UTF-8, and otherwise `{"bytes": ...}` in URL-safe Base64, as in the records; an argument takes either form. Before, an event in CBOR or MessagePack came back from the interface with its bytes replaced, and `party.log` refused a log of such events. `incept`, `rotate` and `interact` take `version` and `kind`, as `credential` does. The spreading of an event to its witnesses is in the records until no visit is left (`witness::Promulgations`, with a store behind it): opened again, it is checked against the log, each receipt it gathered verified against its witness, and the visits go on where they were | The README's limit "The JSON interface": the records given only whole, the spreading not in the records, and no way for a body that is not text | built, with tests in `tests/k19.rs`; released in 0.6.1. It adds to the crate and breaks nothing, so the sibling crates keep their versions |
| K20 | State larger than memory, and secrets wiped. **Built.** A log reads through its store (`Log::open_through`): the latest event of at most a set number of key event logs in memory, the least recently changed leaving first and only once the store holds all of it, and every earlier event read from the store when it is asked for. What was read is held to a digest, in memory, of every record the log verified and wrote (an authenticated tree of records, `src/tree.rs`), so a record altered, removed or put back is an error and never a shorter log. `Log::kel` gives a shared log (`Arc<Kel>`). Both kinds of registry, endpoint records, a juror's evidence and a mailbox read through their store the same way. Memory does not grow with the length of a log, the size of a registry or the count of records: `tests/memory.rs` measures it with a counting allocator, and about 100 bytes stay for each identifier. Opening reads the store once and verifies each event, one at a time, and makes the tree and the index of events by digest, seal and place again. The store trait reads in pages (`Store::page`); `store::Shared` is one store behind many handles. A witness, a watcher, an observer and a registrar open through their store, and `openkeri-serve` does so by default, with 10,000 logs in memory unless the configuration's `cache` gives another number. Secrets are wiped when they are dropped, with the `zeroize` crate: seeds, salts, passcodes, the keys stretched from them, a keeper's secrets, decrypted secrets, X25519 private keys, and signing keys (the `zeroize` feature of `ed25519-dalek`; the other curves wipe their own). The JSON interface wipes the seed, salt and passcode arguments, and the same fields of its answer, after each call. keripy reads key state through its database (`dbdict` in `basing.py`) and does not verify it again; this crate does | The README's limit "A store that is read through": a state machine held its whole state in memory, and secrets were not wiped | built, with tests in `tests/k20.rs`, `tests/bounded.rs`, `tests/memory.rs`, `tests/keripy_logs.rs` and `openkeri-serve/tests/k17.rs`. `Log::kel` and the registries' reading functions changed their types and take the log, which is why the versions are 0.7.0 of this crate and 0.5.0 of `openkeri-store`, `openkeri-net` and `openkeri-serve`, released on crates.io |
| K21 | keripy's transaction state query, and queries that wait kept in the store. **Built.** A witness answers keripy's query at the route `tsn`: `ri` names a registry of keripy's kind and `i`, where it is not empty, a credential of it. The answer is a reply at `/tsn/registry/{signer}` whose record is keripy's registry state (`vn i s d ii dt et bt b c`, in that order) and, where the registry holds the credential, a second reply at `/tsn/credential/{signer}` with keripy's credential state (`vn i s d ri ra a dt et`), each signed with the witness's key and left in the asker's mailbox as well. A party with no key refuses the query, a key state query included, where before a registrar's answer to `ksn` stopped the process. The module `tsn` makes, reads and compares the records; `http::transaction_state_query` asks and `http::transaction_states` takes the answer in, each reply signed by the party asked and naming it in its route. A mailbox keeps each query that waits for a seal as a record in its store, so a host that starts again still answers it. The README's limits are sorted: owed work apart from how the built parts behave, the JSON interface's memory stated as the host's choice, and the blinded update's block stated as the specification's design | The README's limits "Registry events at a witness" (`tsn`) and "The mailbox" (queries that wait held in memory alone) | built, with tests in `tests/k21.rs`. The answer is checked against keripy 1.3.6's source (`Tevery.processQuery`, `RegStateRecord`, `VcStateRecord`), not run against keripy. Released as a minor version at the owner's word: 0.8.0 of this crate and 0.6.0 of `openkeri-store`, `openkeri-net` and `openkeri-serve`, released on crates.io |
| K22 | Keys from a passkey, and the recovery code. **Built.** `keep::Derived` makes an identifier's keys from a secret of 32 bytes or more with HKDF-SHA-256 (feature `hkdf`): the output of a passkey's PRF extension, or a recovery code. The seed of a key is HKDF with an empty salt and the path `{stem}/{ridx}/{kidx}` as the info, so a browser makes the same seed with WebCrypto and the secret does not leave the device; no Argon2id step is needed, since the secret is already random. The stems are `keri-passkey-v1` and `keri-recovery-v1`. An identifier made so commits to two next keys with a next threshold of 1, the passkey's and a recovery key's, and either one rotates it alone. `keep::exit_rotation` writes and signs the rotation that one committed next key makes alone: the key at place 0, a signature that names the key's place in the prior next-key list, the witnesses and their threshold kept, and the new wallet's next keys committed to. The JSON interface has `keep.derive`, `recovery.key` (the recovery key and its digest, never its seed), `recovery.rotate` (the exit rotation over a log given as a stream, with the outcome a validator of the log reaches), `ondex` as an argument of `sign`, and `secret` among the arguments it wipes. `tools/recovery/` holds the recovery page, one HTML file that holds the WebAssembly and forbids every network request, so it opens from a file with the network off; each release publishes it with its checksum. The page makes a recovery code and gives the digest to commit to, and later signs the exit rotation | The owner's decision of 11 December 2026 that an identifier made from a passkey can leave the service that made it, with a recovery tool in this crate | built, with tests in `tests/k22.rs`. The keys are checked against WebCrypto in Node 22.16, and HKDF against RFC 5869. Since test plan 6.1, CI checks every derivation (salt, passkey, recovery code and the inception made from them) against one vector file in Rust, in the WebAssembly in Node, and in Chromium, Firefox, WebKit and Safari, through WebCrypto where it has the step and the WebAssembly where it does not (`tests/data/same-keys/`). A witnessed log that `recovery.rotate` made was read by keripy 1.3.6 and by GLEIF's keripy 1.2.17, which accepted every event and reached the same key state. The page was run in Node over the built WebAssembly, not in a browser. Released in 0.8.2 of this crate, on crates.io; `openkeri-net`, `openkeri-store` and `openkeri-serve` do not change |
| K23 | Witness codes, and following while running. **Built.** A witness can require codes (`codes`): the scheme of the KERI Foundation's witness (`witopnet`, keri-foundation/witness-hk), whose client is keripy's `kli witness authenticate` and the `auths` of its receipt client. The operator admits a controller on a private admission port (`POST /witnesses`, as witopnet's boot server); the controller posts its log to `POST /aids` and gets a secret sealed to its keys (a `P` cipher of a seed primitive holding 32 characters of base32), which the witness keeps sealed to its own key; each event has `Authorization: <code>#<date and time>`, an RFC 6238 password (HMAC-SHA-1, 30 seconds, 6 digits) at a time at most ten minutes old. Without a valid code an event is held as remote and not signed (`Witnessed::NoCode`, `401` at `/receipts`). A watcher takes keripy's signed `/watcher/{watcher}/add` and `/cut`, and an observer openkeri's `/observer/add` and `/cut`, from the controllers its operator lists (`controllers`), as endpoint records under best available data, and follows them from the next round and after a restart. CI runs keripy 1.3.6's `kli witness authenticate` and `kli witness submit --authenticate` against the witness. Tests: `tests/k23.rs`, `openkeri-serve/tests/k23.rs`. Released in 0.9.0 of this crate, and 0.7.0 of `openkeri-net`, `openkeri-store` and `openkeri-serve`, on crates.io: a new outcome of `Witness::witness` (`Witnessed::NoCode`) makes it a minor release, and each sibling crate requires 0.9. `openkeri-net` has a feature `codes`, on by default, for the admission port. In 0.9.1 (and `openkeri-serve` 0.7.1), `POST /aids` no longer asks that the inception name the witness, as witopnet does not: an identifier made with no witnesses can add one by rotation, register first, and send that rotation with a code. In 0.9.2, `codes.authorization` writes a witness's `Authorization` header from the secret alone, and the recovery page takes an identifier's witness secrets and writes a command per witness that posts the exit with a code. In 0.9.5 (with `openkeri-net` 0.7.1 and `openkeri-serve` 0.7.2, which requires 0.9.5), a witness that requires codes also takes signed admissions from the operators its `controllers` setting lists, openkeri's `/witness/{witness}/add` and `/cut` replies posted to its public port after the operator's log (`Endpoints::admission_reply`, `Witness::take_admissions_from`, `Witness::admissions`, `Codes::apply`, `Client::admit`). They admit and withdraw as the admission port does, kept as endpoint records under best available data, so a witness at another host needs no private network to its operator; a reply already acted on is not acted on again, so a withdrawal on the port stands. keripy has no such request; the route follows keripy's `/watcher/{watcher}/add`. |
| K24 | HPKE base-mode ciphers. **Built.** `cipher` seals and opens the `4F` family of codes (feature `hpke`, on unless a build turns it off) with the suite the Trust Spanning Protocol, Release 1.0, names for them: base mode of RFC 9180 with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20Poly1305, in one call, to an X25519 key (`C`). The bytes under the code are the encapsulated key and then the ciphertext with its tag. The caller gives `info` and the associated data: in a message of that protocol they are `YTSP-` and the version with the two identifiers, and anywhere else they are the caller's. The construction is the crate `hpke`'s, over RustCrypto's primitives. Not built: the protocol's second suite (MLKEM768-X25519, whose keys have no CESR code), the other modes and suites of RFC 9180, a context kept open for several messages, and X448 | built, with tests in `tests/hpke.rs`: the vector of RFC 9180 (appendix A.2.1) and the protocol's own (`direct-hpke-base`), made again byte for byte and opened |
| K25 | ML-DSA-65 signing keys, as an experiment behind a flag. **Built, and not part of a default build.** With the feature `ml-dsa` and `--cfg openkeri_unstable` together, `keys` has a fifth algorithm, ML-DSA-65 of FIPS 204: a key pair from a 32-byte seed, signatures in the pure form with an empty context (signing is the deterministic variant), and verification wherever a key is read, so in events, receipts, replies and the logs that credentials rest on. The codes are those of keripy's development branch (2.1.0-dev4, commit `6cef2311b7`): seed `2AAC`, keys `2AAE` and `2AAD`, signature `1AAV`, indexed signatures `0G`, `0H`, `3G`, `3H`. The CESR specification has no post-quantum code and no keripy release has these (CESR pull request 190, open, would add them), so they may change, and a change is not a breaking change of this crate. Every other build refuses the codes. The flag is a `--cfg` so that only whoever builds the final program can give it: no dependency turns the experiment on for another crate. The implementation is RustCrypto's crate `ml-dsa`, which its README states was never audited. Not built: ML-DSA-44 and ML-DSA-87, signatures with a context or a prehash, the Trust Spanning Protocol's `1AAQ` for the same signature (keripy's table gives that code to the Ed448 seed), the JSON interface and the language packages. It closes no conformance row: the two KERI rows that need post-quantum keys stay open until the specification has a code | built behind the flag, with tests in `tests/ml_dsa.rs` (NIST's 25 key generation vectors and Wycheproof's 40 signing vectors, made again byte for byte), `tests/ml_dsa_off.rs` (what every other build refuses) and `tests/ml_dsa_keripy.rs` (keys, signatures and a log exchanged both ways with keripy's development branch, in CI) |
| K26 | The Trust Spanning Protocol, as a sibling crate. **Three stages are built: direct messages, relationships, and nested and routed messages.** `openkeri-tsp` makes and opens a message of the protocol (Trust over IP, Release 1.0) from one identifier to another: confidential under HPKE or the sealed box, or signed only. It makes and reads the invite, the accept, the decline, the referral, the padding message and the generic control message, and its table of relationships takes an application message only from a sender whose invite was taken. It nests a message inside another and forms a relationship there, keeps the route to a destination and sends over it, and makes the message an intermediary sends on, without reading what it passes. An identifier is a KERI identifier, with every signing key of its log and the log's threshold, or a `did:peer:4`. A route is given, or made from the reply path of an invite, and one from outside is held to the same rules: the text leaves the discovery of a route out of its scope. Transports are a second sibling crate, `openkeri-tsp-net`: TCP, TLS, HTTP and HTTPS in the forms `tsp_sdk` reads and writes, since the text defines none. Not built: QUIC and WebSocket. The post-quantum suite is row K27. Where the protocol's text is silent the choice is the crate's, and its guide lists each | built, with tests in `openkeri-tsp/tests`: the ten Ed25519 messages of the protocol's Appendix A made again byte for byte, verified and opened, a refusal test for each rule, property tests and three fuzz targets. The `tsp` job of CI exchanges messages both ways with `tsp_sdk`, the reference implementation: each of the two forms and ends a relationship the other began, accepts a nested relationship the other invited, and sends the other's routed message on. [`openkeri-tsp/RESULTS.md`](openkeri-tsp/RESULTS.md). The transports have tests in `openkeri-tsp-net/tests`: a test of each rule, property tests, a fuzz target, and in the same job messages over the wire with `tsp_sdk`, which sends over TCP, TLS, HTTP and HTTPS and receives over TCP and TLS. [`openkeri-tsp-net/RESULTS.md`](openkeri-tsp-net/RESULTS.md) |
| K27 | The post-quantum suite of the Trust Spanning Protocol, as an experiment behind the flag. **Built, and not part of a default build.** The protocol requires ML-DSA-65 signatures and HPKE with the hybrid KEM MLKEM768-X25519 (X-Wing) beside Ed25519 and X25519. With the feature `pq` and `--cfg openkeri_unstable` together, `openkeri-tsp` signs with an ML-DSA-65 key and verifies its signature under the code `1AAQ`, which has no index, and seals to a key of the hybrid KEM and opens with it, by the kind of the receiver's key. Under it, the feature `ml-kem` of `openkeri` has HPKE base mode with that KEM. In the text the code `1AAQ` and its place in the signature group are provisional (pull request 88 of the protocol's repository, open, would move the signature to an indexed code), and the KEM's HPKE entry is an Internet-Draft, so both may change, and a change is not a breaking change of either crate. Only a `did:peer:4` has such keys here, with the two key prefixes `tsp_sdk` writes, which are in the private-use range of the multicodec table. A KERI identifier with an ML-DSA-65 key is refused, since its log publishes no key of the hybrid KEM. No CESR code exists for a key of the hybrid KEM, and none is invented: the key is bytes. Every other build refuses these keys and the signature. Not built: the indexed code of pull request 88, a KERI identifier with these keys, the sealed box with a hybrid key (the text has none) | built behind the flag, with tests in `openkeri-tsp/tests/pq.rs` (the two identifiers and the message of the protocol's Appendix A that have these keys: resolved, made again, verified and opened; a refusal for each rule; property tests), `tests/ml_kem.rs` (the KEM's round trip and refusals) and a fuzz target with messages of the suite among its seeds. The `tsp` job of CI exchanges messages of the suite both ways with `tsp_sdk`. [`openkeri-tsp/RESULTS.md`](openkeri-tsp/RESULTS.md) |
| K28 | `did:webs`, as a sibling crate. **Built, in four stages: the identifier, the derived document and the two transformations; the designated aliases credential, the two published files, and resolving from their bytes; fetching and serving, the commands, and the exchange with the reference implementation; other key formats, the delegator's service by a rule, an identifier that moved, and forks.** `openkeri-webs` reads and writes a `did:webs` identifier by the grammar of the specification (Trust over IP, draft v0.10.3, commit `2d84ef2b`), with the two URLs its files are published at and the `versionId` and `transformKeys` parameters. It derives the DID document from a log: a verification method for each key of four algorithms, the `ConditionalProof2022` method of a threshold, the two relationships, the services of witnesses, mailboxes, agents and a delegator, the aliases, and the metadata. It transforms a document between its `did:webs` and `did:web` forms. It makes the designated aliases credential, writes `did.json` and `keri.cesr` from what a controller holds, and resolves an identifier from the bytes of the two files by the eight steps of the specification, with the errors of DID Resolution. The crate has no network code and builds to WebAssembly. A second sibling crate, `openkeri-webs-net`, fetches the two files over HTTPS only and serves them. It follows a redirect from one location of an identifier to another and no other redirect, and holds the stream of each other location to the one it resolved, so that two histories of one identifier fail at either location. A caller gives it the key state notices of its watchers, and a notice of another history fails the same way. `transformKeys` gives the keys as `JsonWebKey`, `CesrKey`, `Multikey` or `Ed25519VerificationKey2020`. The service of a delegator is made from the signed location of a witness of the delegator where no URL is given, and held to it; `openkeri did webs alias`, `publish` and `resolve` are the commands. CI exchanges files with the reference implementation, did-webs-resolver 0.3.7 over keripy 1.2, in both directions: each side reads the other's `keri.cesr` whole, and the two documents differ in the four ways the reference is behind the specification and in no other. `did:keri` is not built, and the resolver asks no watcher itself: the query is signed with the caller's keys. Where the specification is silent or its examples do not compute the choice is the crate's, and its guide lists each | built, with tests in `openkeri-webs/tests`, `openkeri-webs-net/tests` and `openkeri-cli/tests/webs.rs`: the examples of the specification made again byte for byte where they compute, a refusal test for each rule and for each step of the resolver, property tests and two fuzz targets. [`conformance/did-webs.md`](conformance/did-webs.md) has each requirement with its status. [`openkeri-webs/RESULTS.md`](openkeri-webs/RESULTS.md), [`openkeri-webs-net/RESULTS.md`](openkeri-webs-net/RESULTS.md) |

### Waiting on others

These cannot be built from the specifications as they stand. Each stays
carried, and is taken up when what it waits on arrives. Decided by the
owner on 7 December 2026.

| item | conformance rows | waits on |
|---|---|---|
| Post-quantum signing keys | KERI: "Surprise Quantum Attack Recovery" (missing) and "KERI Security Properties" (partial) | CESR assigns a code to a post-quantum signature. A code invented here would not interoperate. Row K25 builds ML-DSA-65 as an experiment behind a flag, under the codes of keripy's development branch; it closes neither row |
| The Ed448 seed code `K` and X448 keys | CESR: 2 partial rows, the `K` seed and the `L` key | The `K` code holds 56 bytes and an Ed448 private key is the 57 bytes of RFC 8032: a reference that defines how one becomes the other. For X448, a reference that defines what a key is derived from and what seals to it. keripy computes neither |
| Checks of the watcher, the registrar, the observer and the ledger registrar against keripy | none: each is checked against this crate's own client | keripy ships a service of that kind. keripy 1.3.6 ships none |
| A sparse Merkle tree over every registry event of an issuer | none: the ACDC specification describes it and names no construction | A construction named by the specification |

The X25519 derivation (CESR: "encryption keys and ciphers") is built and
gives the keys of libsodium's own conversion test (row K15).

## What the read changed

- **Version 2 moved forward.** It was the last format row. The
  specifications are written in version 2 only, and the messages of K7 and
  every item of K6 are defined on version 2 shapes. Building them on
  version 1 first would mean building them twice. Version 2 is now K4,
  before the log, the credentials and the messages are completed.
- **Fixes come first.** Six rules that the crate broke or skipped at the
  read are K1, ahead of any new feature.
- **CESR is split by framing and operation, not by table.** The code tables
  mix algorithms, numbers, labels and text by size. A reader needs the size
  of every code to frame a stream, so K2 holds every size and K3 adds the
  operations.
- **Encryption has a row.** The code tables require encryption keys and
  ciphers; they are in K3.
- **Registries with backers moved back** and are named as keripy's, since
  the ACDC specification does not have them. The registry it does have is
  in K6.
- **Added, from the specifications:** three more message types, every kind
  of seal, nested thresholds, ledger registrar backers, bulk issuance,
  issuance with no registry, watchers and judges.
- **Named as keripy's, since no specification defines them:** key state
  notices, multi-signature coordination, the witness tally, most escrows,
  and the states of IPEX.

The specifications contradict themselves in a few places (a field present
in an example and absent from its list, a code printed two ways). Each
table lists those it found. A row that meets one settles it against keripy
and records the choice.

## Decided

Decided by the owner on 6 December 2026.

- **Network and storage live in sibling crates.** This crate holds each
  protocol as a state machine that takes messages in and gives messages out,
  with storage behind a trait and an in-memory version included. Transport,
  a database, and runnable witness and watcher services are separate crates
  in this repository that depend on this one. Each is published when it has
  working code, not before. The three are now published: `openkeri-store`,
  `openkeri-net` and `openkeri-serve`.
- **The rules of the vLEI are a sibling crate too.** `openkeri-vlei` holds GLEIF's
  governance framework, so this crate stays free of any one ecosystem. Decided on
  16 December 2026.
- **The C interface is a sibling crate.** C is reached only with unsafe code, and this
  crate forbids it, so `openkeri-c` holds the three functions that need it. Each other
  language calls those.
- **New primitives come from vetted crates.** The other curves and hashes,
  CBOR, MessagePack, Argon2 and JSON Schema validation are not written here.
  Each heavy piece sits behind a feature that is on by default, so a plain
  dependency on the crate gets everything and a constrained build can turn
  off what it does not need. No KERI package is used.
- **Full means the three specifications.** `did:webs` and `did:keri`, the
  agent interface of KERIA and Signify, and the Trust Spanning Protocol stay
  out. They are separate specifications built on KERI. (Changed on 25 December
  2026 for the Trust Spanning Protocol: it stays out of this crate, and a
  sibling crate builds it. Row K26. Changed again on 25 December 2026 for
  `did:webs`: it stays out of this crate, and a sibling crate builds it.
  `did:keri` stays out. Row K28.)

Decided by the owner on 7 December 2026.

- **Post-quantum signing keys stay open.** The two KERI rows that need
  them are left open until CESR assigns a code to a post-quantum
  signature. No code is invented here. (An experiment was added on
  25 December 2026, with the rows still open: row K25.)
- **The Merkle tree behind a root seal is built.** It is the tree of
  RFC 6962 with the crate's digests, with inclusion proofs and a typed
  seal. The README states it as this crate's choice, since the
  specifications name no construction. Row K11.
- **Ed448 is built; X448 stays carried.** The first decision of the day
  left both carried. The second, at row K15, built Ed448 keys and
  signatures on `ed448-goldilocks-plus`, checked against the test vectors
  of RFC 8032. It is a fork kept by one maintainer, since the RustCrypto
  crate is a pre-release, and it sits behind the feature `ed448`, on by
  default. The seed code `K` and the X448 key code stay carried.
- **The HPKE ciphers stay carried.** No suite is chosen here. (Changed on
  16 December 2026: row K24.)
- **The JSON interface holds state behind handles.** A state machine is
  opened once and named by a number in later calls, and its records are
  exported and imported as JSON. The other choices were to hand the whole
  record to every call, which verifies it again each time, and to leave
  the state machines out of the interface. Row K16.
- **A mailbox keeps thirty days and ten megabytes for a recipient unless
  told.** The limits are the operator's, by age and by size, since the
  members of a group read one mailbox from different places and a message
  one of them has read is still owed to the others. The other choice was
  to remove what a reader's query had passed. Row K17.
- **A plain answer to a mailbox query is asked for with `Accept`.** The
  messages come one after the other as they are, and the reader's new
  places in a header. A reader of keripy's sends no such header and gets
  server-sent events as before. The other choice was Base64 inside the
  events, which keripy could not read. Row K17.
- **A watcher is told its peers.** It fetches their copies of the logs it
  follows and takes them in as from anyone, so a version it was not shown
  becomes a fork in its own log and evidence its juror keeps. Evidence is
  given to whoever asks and is checked by whoever receives it. Row K17.
- **Storage is first.** After the Merkle tree, the next row is K12: the
  storage trait in this crate with the in-memory version behind it, then
  the sibling database crate. The order of the rows after it was not
  decided then.
- **The services are one crate with one binary.** `openkeri-serve` has a
  library and a binary with a subcommand for each service, which is the
  usual practice for a set of related servers: one version, one
  configuration format, and each service still usable from the library.
  Row K14.
- **A witness signs for the identifiers that name it, or for a list.**
  With no list in its configuration a witness signs for every identifier
  that names it; with one, only for those on it. This is what keripy
  1.3.6 does.
- **The ledger registrar writes through a trait, and ships with a ledger
  in a file.** Row K14.
- **This crate chooses no ledger.** It is a library for other
  applications, and the ledger is chosen by whoever builds one. The crate
  gives the traits, the rules an implementation keeps, a check that runs
  one against them, and the ledger in a file as the reference. Decided by
  the owner on 7 December 2026, which closed the item that waited on a
  choice of ledger. Row K18.
- **A Merkle proof travels beside the stream, as JSON.** CESR has no code
  for a proof, and a code made up here would be read by this crate alone
  and broken by a later one of the specification's. Row K18.
- **A registrar signs what it reports of its ledger.** Asked what its ledger
  holds, a registrar answers with its own key's signature, so the answer
  is its own statement, whoever passes it on. A validator that can read the ledger
  itself needs no such answer. Row K18.
- **Storage is written through, on `redb`.** Each state machine keeps
  its working state in memory and writes every change it accepts to the
  store. A store is verified again when it is opened. The database crate
  uses `redb`. Reading through the store, for state larger than memory,
  was left for later and built in row K20 on the same trait.
- **A new store is moved into place whole.** Test plan 5.3 found that a
  store cut to nothing opened as a new, empty one, since redb makes a
  database in an empty file. A new store is made under another name and
  moved into place, and an empty file is refused.
- **A store is sealed beside its file.** An older state of a store file is
  a sound file, and test plan 5.3 found two that were served: a whole
  older copy put in its place, and, after a kill, a store whose latest
  commit was damaged, which redb's repair takes for one a crash tore and
  drops. The file now counts
  its commits in the transaction of each, and after each commit, before
  the write is answered, the count is written over the last one in a seal
  beside it (`<store>.seal`). A store behind its seal is refused as rolled
  back; one ahead met a crash or a power cut, and opens. The seal is not
  synced at each commit, and commits stay in one phase: syncing it and
  committing in two phases, as first built, took four times as long a
  write (79 ms against 20 ms on a Mac, on 22 December 2026) and saw
  only one thing more, a rollback of the last commits before a power cut.
  A missing seal is refused rather than made again, which would take any
  copy as the latest. Stores made before seals open once sealed with
  `openkeri-serve seal` or `openkeri seal`, an explicit operator step. The
  seal holds the count and the store's identifier, not a digest: the count
  sits in redb's checksummed commit, and the identifier ties the seal to
  its store. An older copy of both the store and its seal is not told from
  the latest on one host; that takes a record kept elsewhere.
- **A store's position is given, and the record of it is the deployer's.**
  The owner decided on 25 December 2026 that openkeri keeps no record off
  the host. `File::position` gives a store's identifier and its count of
  commits, `File::open_at` refuses a store before a position, and
  `openkeri-serve` gives the count among its counters. Where the position
  is kept is for the program that runs the store, which knows what is off
  its host. The alternatives were a record file on a mount from another
  host, written by the service, and a record held by another service over
  the network. No other KERI implementation that was read (keripy, KERIA,
  witness-hk) has a guard against an older database.
- **A backup is read in one transaction.** `File::backup` copies every
  table from one read transaction into a new file, as redb's maintainer
  advises and as LMDB's `mdb_env_copy2` does, so writes are not held. The
  cost is that the store's file grows by what is written during a backup.
  `restore` puts a backup back only where it is shown to be the latest, or
  with `forget`; it then counts on past the highest count shown and leaves
  a mark, as etcd's restore raises its revision. No command undoes a local
  event.
- **A store is migrated by an explicit step.** The owner decided on 25
  December 2026 that a store of an earlier format is refused until
  `migrate` is run, and is not changed when a later version opens it: an
  upgrade changes no store that its operator did not ask it to, and the
  copy taken first is there to go back to. The alternative was a store
  that migrates itself on open. The steps are a list in `openkeri-store`,
  made in one transaction with the new format; the format is 1, and the
  only step is the one `seal` made for stores from before seals.
- **What is read back from a store is held to a digest in memory.** At
  first a log read back was replayed and verified whole, and a whole log was
  the least that was kept in memory, so memory and the time of a request
  grew with a log's length (test plan 5.1). Now each state that reads
  through its store holds the root digest of a tree over its records, and
  reads the records a request needs, with the nodes that lead to them. Each
  stored event is still verified in full when the store opens, in the order
  it was taken in; a record read later is the one that was verified then, or
  written since, byte for byte: the event, its signatures and receipts, its
  place, the key state after it, and whether it was superseded. That finds
  what a replay found, and also what it did not: a log cut short, or a
  receipt or a revocation removed. The tree and the indexes are made again
  from the verified events at each open, so a store written before them
  needs no step of its own. The digest is Blake3-256. Row K20.
- **A failed read is an error, and part of the interface.** A read of a log,
  a registry, a mailbox or a record can fail once it goes to a store. Each
  such function gives a `Result`, and an iterator gives one for each item: an
  empty answer or a shorter log would pass for the truth. `Log::kel` still
  gives an `Option`, for callers that only ask whether a log is there;
  `Log::read` gives one answer for a log that is not held and another for one that cannot be read.
- **A witness tells its peers of its latest 1,024 events.** What it had to
  tell a witness that was out of reach was held in memory without a limit.
  A peer that misses more gets those events from a controller, or from
  a log query.
- **Transport is next, on `tokio`, `hyper` and `rustls`.** After storage
  the next row is K13. The HTTP form of a message is data in this crate;
  the sibling crate `openkeri-net` sends it, with a client, servers for
  HTTP, HTTPS and TCP, and gossip between witnesses. The mailbox goes
  with the runnable services of K14. The order of the rows after K13 was
  not decided then; K14 was built next at the owner's word.

Decided by the owner on 16 December 2026.

- **The HPKE ciphers are computed, by the suite the Trust Spanning Protocol
  names.** CESR still names none, and keripy computes none. The protocol
  gives the `4F` family of codes one meaning for X25519 keys, so a cipher
  made here is one another implementation of it opens. Outside that
  protocol's messages the caller chooses `info` and the associated data.
  X448 stays carried. Row K24.

Decided by the owner on 16 and 25 December 2026.

- **ML-DSA-65 is built as an experiment.** On 16 December the owner chose
  to build post-quantum signing keys before CESR has a code for them, off
  unless asked for and marked as an experiment. On 25 December he chose
  the codes: those of keripy's development branch, which assigned a full
  set on 9 December, and not a code of this crate's own, so that no code
  is invented here and events can be checked against keripy.
- **The experiment sits behind an unstable flag.** Programs that rely on
  this crate must not get provisional codes through a dependency, so the
  experiment needs `--cfg openkeri_unstable` beside its feature, and the
  flag is outside the version guarantees. It becomes an ordinary feature
  when the CESR specification has the codes. Row K25.

Decided by the owner on 25 December 2026.

- **The Trust Spanning Protocol is a sibling crate, built from the text.**
  `openkeri-tsp` reads and writes the protocol's messages itself. It is not
  a bridge to `tsp_sdk`, the reference implementation: that crate is built
  only in CI, from a pinned commit and outside this repository's lock
  files, to exchange messages with. Direct messages came first,
  relationships second, and nested and routed messages third. Row K26.
- **A `did:peer:4` is read there too.** The reference implementation and
  the protocol's test vectors use that method, so without it no message
  could be exchanged with another implementation. No other DID method is
  resolved.
- **Transports are a second sibling crate, in `tsp_sdk`'s forms.** The
  protocol's text defines no transport and leaves each binding to documents
  that are not published. `openkeri-tsp-net` has TCP, TLS, and HTTP and
  HTTPS with server-sent events, as the reference implementation writes
  them, on the libraries `openkeri-net` already uses. `openkeri-tsp` keeps
  no network code. QUIC and WebSocket are left out. Row K26.
- **The protocol's post-quantum suite is built as an experiment.** The
  signature is under `1AAQ` alone, as the text and `tsp_sdk` have it, and
  not under the indexed code a pull request to the protocol proposes. Only
  a `did:peer:4` has the keys: a KERI identifier with an ML-DSA-65 key
  stays refused, since nothing defines where its log would publish a key
  of the hybrid KEM. The crates `ml-kem` and `x-wing` are accepted, built
  only with the flag. It sits behind `--cfg openkeri_unstable`, as row K25
  does. Row K27.
- **Of finding a route, only what the text defines.** A route is made from
  the reply path of an invite, a route from outside is held to rules before
  it is kept, and an intermediary forms a relationship with a public next
  hop and then sends on. The text leaves the discovery of a route out of
  its scope, and so does the crate. Row K26.
- **`did:webs` is two sibling crates, built from the text.** `openkeri-webs`
  derives and transforms documents with no network code, so it builds to
  WebAssembly. A second crate will fetch and serve. It is an ordinary crate
  and not an experiment behind the flag: the specification is a draft, and
  each release names the revision and the commit it follows. Row K28.
- **Where the `did:webs` draft is silent, the registered name and the
  strict reading.** A secp256r1 key is written with the curve name `P-256`,
  which RFC 7518 registers. A resolver will fetch over HTTPS only, with no
  fall back to HTTP. The reference implementation is behind the draft, so
  the exchange with it in CI asserts the known differences and no
  others. Row K28.
- **A `did:webs` resolver follows one kind of redirect and compares the
  locations it is given.** The draft lets a controller redirect an identifier
  that moved and has two streams that diverge invalid, and states neither
  which redirect a resolver follows nor where it finds the second stream. A
  redirect is followed from the `did.json` of one location to that of another
  location of the same KERI identifier, at most three times, and the new
  stream must designate the new identifier. The second stream is that of each
  `equivalentId`. A location that does not answer is passed over, so that a
  host that is down does not take the others with it. Row K28.
- **A watcher's notice that is ahead does not fail a resolution.** The draft
  has the smaller stream a prefix of the larger, so old files that belong
  together are valid. The caller reads the sequence number of the notice
  beside the version of the result. Row K28.
- **A `versionId` is resolved after the files are held to each other.** A
  web server has one `did.json`, the current one. So the files are verified
  as they stand now by every step, and then the document of the event asked
  for is derived, where the identifier was a designated alias at that event
  too. A stream that does not verify is the error `INVALID_DID_DOCUMENT` of
  DID Resolution, which has no closer one. Row K28.
