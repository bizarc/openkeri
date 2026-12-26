# openkeri

Key event logs, witness receipts, chained credentials and their registries,
written from the KERI, CESR and ACDC specifications. The crate validates
each message that a caller gives it. It holds no network code and no storage, depends on
nothing else in this repository, and is licensed Apache-2.0 so it can move
to a repository of its own. Its one source of randomness is the operating
system's, behind the feature `entropy`, and only key keeping and a
witness's codes draw on it.

It uses no KERI, CESR or ACDC package. The primitives come from vetted
crates: `ed25519-dalek` for signatures, `blake3` for digests,
`serde_json` (with field order preserved) for JSON, `ciborium` for CBOR
and `rmp-serde` for MessagePack. The other algorithms come from `k256`
and `p256` (ECDSA), `ed448-goldilocks-plus` (Ed448), `blake2`, `sha2` and `sha3` (digests), and
`crypto_box` with `curve25519-dalek` (X25519 sealed boxes), `hpke` (HPKE
base-mode ciphers), `argon2`
(nonces and keys derived from a salt), `hmac` (HKDF-SHA-256, for keys
derived from a passkey's secret, and HMAC-SHA-1 with `sha1`, for a
witness's codes), `jsonschema` (schema validation,
with no network code) and `getrandom` (the operating system's
randomness). Everything after `serde_json` sits behind a feature of its
own (`cbor`, `msgpack`, `secp256k1`, `secp256r1`, `ed448`, `blake2`, `sha2`, `sha3`,
`x25519`, `hpke`, `argon2`, `hkdf`, `schema`, `entropy`, `codes`), each on unless a build
turns it off. Two more features, `ml-dsa` and `ml-kem`, are off unless asked for and do
nothing alone: each is an experiment that also needs `--cfg openkeri_unstable`. With the flag
the first brings in the crate `ml-dsa`, and `hpke` brings in `ml-kem` and `x-wing` (the limits
below, and roadmap rows K25 and K27).

## What is built

| module | holds |
|---|---|
| `cesr` | every code of the KERI/ACDC tables, read and written in text and in binary as a code and raw bytes: the 104 primitive codes, the indexed signature codes, small and large count codes, the genus and version code, and the two count code tables (version 1.00 from keripy, version 2.00 from the specification) |
| `stream` | one reader for a stream of JSON, CBOR and MessagePack maps and count code groups, in text or binary; it frames each group and reads inside it, and carries what the crate does not act on. A stream is written as annotated text, one frame to a line, and read back |
| `path` | SAD paths: resolved against a map, and written as a primitive |
| `said` | self-addressing identifiers: the digest of the data that holds it, in field order, over JSON, CBOR, MessagePack or the CESR-native form; version strings in the version 1 and version 2 forms |
| `native` | CESR-native messages: key events and receipts with fixed fields, the routed messages, credentials as field maps or with fixed fields, section messages, registry events, and the maps, lists and seals inside them |
| `digest` | the nine digest codes: Blake3, Blake2b, Blake2s, SHA3 and SHA2 at 256 bits, and Blake3, Blake2b, SHA3 and SHA2 at 512 bits; a digest is checked with the algorithm its code names |
| `namespace` | an identifier taken off the front of a namespaced identifier |
| `store` | storage behind a trait: named tables of ordered keys, a store in memory, and a wrapper that writes each change a state machine accepts and opens it again from the store, with every stored event verified again, a store shared between handles, and reading in pages. A database behind the same trait is the sibling crate `openkeri-store` |
| `http` | messages as HTTP requests and responses, as data, in keripy's form; what a witness, a watcher, a registrar or observer of credential registries and a ledger registrar answer to each request; an introduction's answer taken in verified. No connection is opened: the sibling crate `openkeri-net` sends these over HTTP, HTTPS and TCP |
| `mailbox` | messages kept for a party that has no server of its own: the forwarding message, the signed query that reads a mailbox, and its answer as server-sent events, in keripy's form |
| `observer` | what a registrar and an observer of credential registries hold: logs and the registries they anchor, taken in and served as streams, with the Merkle proofs of the events that were anchored under a root served beside them |
| `merkle` | the Merkle tree behind a Merkle tree root seal: the tree of RFC 6962 with the crate's digests, inclusion proofs, and the seals that anchor a root. The construction is the crate's choice, since the specifications name none |
| `keys` | a signer made from a seed the caller supplies, for Ed25519, ECDSA secp256k1, ECDSA secp256r1 and Ed448; verification by the algorithm the key's code names |
| `cipher` | X25519 keys derived from an Ed25519 key pair, and sealed boxes under the cipher codes; HPKE base-mode ciphers under the `4F` family of codes, by the suite the Trust Spanning Protocol names, with the caller's `info` and associated data (feature `hpke`); the caller supplies the once-only bytes |
| `keep` | key keeping: an identifier's keys stretched from one salt at keripy's paths and tiers, or made at random; keys derived from a passkey's secret or a recovery code with HKDF-SHA-256, the same keys WebCrypto makes, and the rotation a recovery key makes alone, at the end of the log or in place of the interactions since the last rotation; a keeper that makes the keys of an inception and of each rotation, signs with them, erases the seeds a rotation retires and makes any salted key again; every salt and seed held as a sealed box cipher to one key pair, with a stored form that opens only with that pair's seed; the pair a passcode gives |
| `threshold` | simple and weighted signing thresholds, summed exactly; a weight may stand over a list of weights, one layer deep |
| `seal` | the seven kinds of seal, each held to its labels in order, as a map an event anchors or as an attachment under its count code |
| `event` | inception, rotation, interaction, delegated inception and rotation, receipts, seals, and messages with their attachments, in version 1 or version 2 of the protocol; signatures on a part of a message (pathed material), and a message enclosed in a group |
| `routed` | query, reply, prod, bare, exchange inception and exchange messages, in version 2 and in keripy's version 1; their signatures checked against the key state that made them, by reference to an establishment event, by the latest one, by a key that never rotates, or by a seal in the sender's log; exchange transactions as chains; data sealed in a log; an escrow that keeps a message whose signer's log is not yet held and gives it back when it can be checked |
| `bada` | stored records that take only a later update: later in the log for a sealed one, a later key state or a later date for a signed one; nullified, never deleted |
| `endpoint` | introductions by URL (OOBI) in every form of the specification, as data; the signed replies that authorize an endpoint provider in a role and its URL; keripy's signed requests that a watcher watch an identifier (`/watcher/{watcher}/add` and `/cut`), and the crate's own that an observer follow a registry (`/observer/add` and `/cut`); data fetched by digest, checked |
| `codes` | a witness's codes, as the KERI Foundation's witness (`witopnet`) asks for them and keripy's client sends them: controllers its operator admits, a secret for each, sealed to the controller's keys and kept sealed to the witness's, and RFC 6238 one-time passwords in the `Authorization` header. Where a witness requires codes, an event without a valid one is held as remote and not signed |
| `notice` | keripy's key state notice, made from a log and compared with one |
| `kel` | the key event log: each event checked against the key state before it; witness receipts counted against the threshold, whether attached to the event or sent after it in a receipt message; signatures and seals by other identifiers checked against their logs; forks recorded; recovery by a superseding rotation, for a delegated identifier as its delegator's log orders it; a first-seen number for each event, and replay in that order; escrows for what a later arrival may cure; local and remote events |
| `witness` | the witness's part: a local event is verified, and the first version seen is signed, stored and acknowledged; the controller's round-robin plan for spreading receipts, kept in a store and taken up again where it was, and a witness's gossip of its receipts to the other witnesses, both as data; the tallies that make agreement immune, and a validator's own tally |
| `delegation` | the delegator's approval: the delegate's and its witnesses' signatures verified, a remote event or a wholesale change of witnesses refused, the seal to anchor and the receipt that gives its place |
| `group` | coordination of a multi-signature group, after keripy: the `/multisig` exchange messages, and members' signatures on one event gathered until they meet its threshold |
| `ipex` | the credential exchange protocol, after keripy: `apply`, `offer`, `agree`, `grant`, `admit` and `spurn`, each held to its place and its sender; commitments through a digest; the rules of chain-link confidentiality and contingent disclosure |
| `watch` | watchers that hold logs first seen and are compared as a pool; a juror's evidence of duplicity; a judge that checks evidence against logs of its own |
| `acdc` | credentials with issuer, schema, registry, attributes or an aggregate of blinded blocks, edges and rules, each block with its own digest; in version 1, or in version 2 with the digest of the most compact form. A version 2 credential is compacted, partly or selectively disclosed and expanded block by block, read as a tree of edge groups and a tree of rules, sent section by section, and reduced to a metadata credential. It is written and read in JSON, CBOR, MessagePack and the CESR-native form, and travels signed in a stream with key events. A group of edges gives the average of a property of the credentials it points to |
| `schema` | JSON Schema 2020-12 as the ACDC specification uses it, and draft-07, which the published vLEI schemas state, for a verifier to read: a schema held to its digest, its dialect and its references, and a credential validated in any of its forms; the rules an issuer's schema follows when it is published |
| `registry` | the registry of the ACDC specification: inception, update and blindable update (`rip`, `upd`, `bup`), each counted only when the issuer's log anchors it; blinded and bound blinded blocks and their attachments; typed and blinded media values |
| `bulk` | bulk issuance: many copies of one credential that cannot be linked, under one commitment, each proved with its blinding factor and the list, or with a proof under a Merkle root |
| `salt` | nonces derived from a shared salt at the paths the ACDC specification names |
| `tsn` | keripy's transaction state notices: the state of a registry of keripy's kind and of a credential in it, made from the registries held and compared with them |
| `tel` | keripy's version 1 registry, with or without backers: inception, rotation of the backers, issuance and revocation (`vcp`, `vrt`, `iss`, `rev`, `bis`, `brv`, and the four of the PTEL draft that hold a credential's digest), each counted only when the issuer's log anchors it and, in a registry with backers, when the backers in force have signed it; an event that lacks its anchor or its signatures waits. A witness named as a backer signs the events its issuer's log anchors |
| `registrar` | ledger registrar backers of a key event log: the registrar's part (verify an event, owe its ledger the entry, and write what is owed on any ledger), the registrar backer seal that counts, and the registrar's metadata in a bare message. A validator's log reads a registrar's ledger, and each registrar whose ledger holds an event for good counts toward the backer threshold |
| `ledger` | what this crate asks of a ledger, and no ledger of its own choosing: the reading trait a validator uses and the writing trait a registrar uses, the rules an implementation keeps (an entry is final, pending or absent, and only a final one counts), a ledger in memory, and a check that runs any implementation against the rules |
| `verify` | a report on a credential and every credential its edges name: a fork in the issuer's log or in the log of any delegator up its chain; its state in a registry of either kind or by a seal of its digest in the issuer's log, its schema where the verifier holds schemas, the operators of its edge groups (`AND`, `OR`, `NAND`, `NOR`) and edges (`I2I`, `NI2I`, `DI2I`, `NOT`), a chain that leads back to itself, and a problem for any edge the crate cannot read; whether the credential leads back to an issuer the verifier trusts, where it names any; the age of the registry state; what was not checked; whether a signature was made by the keys in force at an event |
| `api` | all of the above as one function over JSON, which the `wasm` feature exports: operations that are given all they work on, and parties behind handles (a controller, a witness, a watcher, a registrar, an observer) whose records are exported whole or write by write and opened again. A message that is not text travels in Base64 |

The rules a log enforces:

- **Inception.** The identifier is the event's digest, or its one key. The
  signatures meet the event's own threshold.
- **Rotation (pre-rotation).** The keys revealed are the ones the prior
  establishment event committed to by digest, enough of them to meet that
  event's next threshold. The current signing key cannot rotate; only a
  committed key can.
- **Interaction.** The signatures meet the current threshold.
- **Order.** The sequence number and the prior digest continue the log.
- **Witnesses.** Enough of the identifier's witnesses signed the event.
  A witness is named by a key that cannot rotate. A receipt message adds
  its receipts to the event it names.
- **Endorsements.** A signature by an identifier that is neither the
  controller nor a witness names its signer, and is checked against the
  keys of the signer's establishment event it names, or of the latest one.
- **Seals.** A seal has the labels of its kind, in their order. A field map
  with a seal's labels out of order is refused; one with any other labels is
  data and anchors nothing.
- **Traits.** `EO` refuses interactions, `DND` refuses delegated events,
  `RB` asks for a registrar backer seal for each backer, and of `RB` and
  `NRB` the later holds.
- **Fields.** An event has the fields of its type, in their order, and no
  others.
- **Delegation.** The delegator's log anchors a delegated event in a seal.
  A seal source couple may point at any event of that log that holds the
  seal. The log keeps the couple of the first such event.
- **Forks.** A second validly signed event at a sequence number the log
  holds makes the log duplicitous. The log keeps the event it saw first and
  holds the other as evidence.
- **Recovery.** A rotation supersedes an interaction at its sequence number,
  and every event after it, when no rotation has been accepted there or
  later. An interaction offered where the log holds a rotation is refused.
  A delegated rotation also supersedes the latest delegated rotation at its
  sequence number when the delegator anchored it later: in a later event,
  later in one event's seal list, or in an event that superseded the one
  that anchored the other. A delegated event stays accepted when the
  delegator's recovery supersedes the event that anchored it. The
  delegator and the delegate recover it with a new delegated rotation.
- **First seen.** Each accepted event gets a first-seen number. Superseded
  events stay, and the log replays every event in the order it saw them.
- **Local and remote.** A validator takes an event of an identifier it
  controls, witnesses or delegates from a local source only.

`Log::process` refuses what it cannot accept now. `Log::receive` holds in
escrow what a later arrival may cure, and tries it again after each
acceptance: an event that arrived before the one it follows, an event with
too few signatures or witness receipts, a delegated event its delegator
has not yet anchored, a receipt for an event not yet held, an endorsement
whose signer's log is not yet held, and a remote event that must come from
a local source. The escrow has a limit, and the caller drops what has
waited too long (`retain_escrowed`, on the log and on the registries of
both kinds): the crate reads no clock.

## What is left out

The goal is a full implementation. The first list is work the crate owes
and cannot build until others decide something, each item under "Waiting
on others" in `ROADMAP.md`. The second list gives how the parts that are
built behave: what is left to whoever deploys the crate, what keripy has
no counterpart for, and what a specification leaves to another party.
None of it is owed work. Neither list changes what is here.

- **The Ed448 seed code and X448.** Their codes are carried. An
  Ed448 signer is made from the 57 bytes of RFC 8032, not from the seed
  code `K`, which holds 56. The crate does not derive X448 keys.
  Post-quantum algorithms have no codes in the specification's tables.
  Roadmap: "Waiting on others".
- **ML-DSA-65 is an experiment behind a flag.** A build given the feature
  `ml-dsa` and `--cfg openkeri_unstable` together makes, signs with and
  verifies ML-DSA-65 keys (FIPS 204) wherever a key is read, under the
  codes of keripy's development branch. No released specification and no
  keripy release has those codes, so they may change, the flag is outside
  this crate's version guarantees, and every other build refuses them. Only
  whoever builds the final program can give the flag
  (`RUSTFLAGS="--cfg openkeri_unstable"`); a dependency cannot turn it on.
  An identifier that is meant to last should not be made with such a key.
  The JSON interface and the language packages do not have it.
  Roadmap: row K25.
- **The hybrid KEM is an experiment behind the same flag.** A build given
  the feature `ml-kem` and `--cfg openkeri_unstable` together seals and
  opens HPKE base-mode ciphers with MLKEM768-X25519 (X-Wing), the KEM the
  Trust Spanning Protocol requires for its post-quantum suite:
  `cipher::seal_base_hybrid` and `cipher::open_base_hybrid`. Its HPKE entry
  is an Internet-Draft, and no CESR code exists for its keys, which are
  bytes here. The flag is outside the version guarantees, and no other
  build has the functions or builds the KEM's crates. Roadmap: row K27.
- **HPKE is one suite, to X25519 keys.** CESR gives the `4F` family of
  codes to HPKE base-mode ciphers and names no suite. `cipher` computes the
  one the Trust Spanning Protocol (Release 1.0) names for those codes:
  DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20Poly1305, sealed and
  opened in one call, with `info` and the associated data given by the
  caller. A cipher made with another suite under the same codes does not
  open. That protocol's second suite, to MLKEM768-X25519 keys, is not
  built: those keys have no CESR code. Roadmap: row K24.
- **Sparse Merkle trees.** `merkle` builds one tree, that of RFC 6962.
  The ACDC specification also describes a sparse tree that an issuer keeps
  over every registry event; it names no construction, and none is built.
  Roadmap: "Waiting on others".

Limits of what is built:

- **The JSON interface.** A handle lasts as long as the process, and the
  host keeps the records: whole, from `party.export`, or write by write,
  from `party.changes`. The records hold the spreading of an event to its
  witnesses until no visit is left. Bytes that are not text, such as an
  event in CBOR, pass as `{"bytes": ...}` in Base64 inside the JSON; the
  WebAssembly build exports one function, over text.

- **The seed of a keeper.** `keep::Keeper` is stored as one record, with
  every secret a cipher once it is under protection. Keeping the seed that
  opens it on another device is the caller's.
- **A store that is read through.** `Log::open_through` reads a store
  through: at most a set number of key event logs have their latest event
  in memory, the least recently changed leaving first, and every other
  event, receipt and fork stays in the store and is read when it is asked
  for. What a log takes in memory does not grow with its length. The
  registries of both kinds, signed replies, a mailbox and a juror's
  evidence read through their store the same way. For each identifier
  about 100 bytes stay in memory: its name, in the log's list of what it
  knows. A record read back is held to a digest, in memory, of every
  record the state verified and wrote, so one that was altered, removed
  or put back as it was earlier is an error, and never a shorter log or a
  missing revocation. `openkeri-serve` reads through its store, with
  10,000 logs in memory unless its configuration gives another number. Opening
  reads the whole store once and verifies each event, one at a time.
  Three things still take memory for as long as they run: a recovery
  holds the events it supersedes, a whole log or registry sent as one
  answer is put together in memory, and messages in escrow stay there, up
  to `Log::escrow_limit`. A state opened without a store behind it, with
  `Log::new` or `Log::open`, holds everything in memory. A party behind
  the JSON interface does too, and
  the host decides where its records go (`party.changes`,
  `party.export`) and how much it opens at once: that is the host's
  choice, not the crate's.
- **Secrets in memory.** Seeds, salts, passcodes, the keys stretched from
  them, decrypted secrets and signing keys are wiped from memory when they
  are dropped, and so are the copies made on the way: text, bytes, and what
  a hash or a growing buffer held. `Debug` and errors show none of them. The
  JSON interface wipes the arguments it read and the answer it gave, and
  `wipe::Json` does so for a Rust host's own. Tests look for each secret in
  the memory that was given back (`tests/wiped.rs`). What is not wiped:
  - a copy the compiler makes on the stack or in a register when a value
    moves, and one the operating system makes (swap, a core dump, the
    arguments and the environment of a process);
  - a JavaScript string, which is the host's and cannot be wiped, and what
    the browser copied on the way into WebAssembly;
  - the one-time private key inside `crypto_box`'s `seal`, which leaves its
    bytes on the stack;
  - a witness-code secret on its way through the HTTP and TLS buffers of
    `openkeri-net`;
  - what a store holds in the clear, in the pages `redb` keeps, such as a
    keeper with no passcode;
  - the copies `clap` makes of `openkeri keeper new --salt`, and a secret the
    terminal shows.
- **A witness's or a watcher's key may be held elsewhere.** `keys::Sign`
  is what the crate asks of such a key, and of a group member's: `Signer`,
  which holds one in memory, implements it, and a key service or a
  hardware module is an implementation of your own. It may fail: the event
  is held, nothing goes out unsigned, and the event is signed when it is
  sent again. It blocks until it answers, so it sets its own limit on the
  time. Each signature is verified before it is used.
- **Connections.** This crate opens no connection: `http` gives each
  message as a request and gives what a witness or a watcher answers. The
  sibling crates `openkeri-net` and `openkeri-serve` send the messages
  and run the services.
- **The mailbox.** A host removes a message once it is older than the
  host keeps, and the oldest messages of a recipient that holds more than
  the host allows: thirty days and ten megabytes in `openkeri-serve`
  unless its configuration gives other limits. A reader that was away longer
  misses what was removed. A message that is not one line of text, such
  as an event in CBOR, does not travel as a server-sent event: a reader
  gets it by asking for a plain stream, which keripy does not do.
  `mailbox::reach` gives the address for a message to a recipient, as keripy
  decides it, and the sender still makes the visits. A query for a log
  that names a seal is held until the log anchors the seal, 1024 at most,
  and is kept in the store: a host that starts again still answers it.
- **Duplicity.** A watcher keeps evidence of each fork its own log
  shows, compares what it holds with the watchers it is told are its
  peers, and gives the evidence to whoever asks. It reports only on the
  identifiers it follows, and it publishes nothing by itself: a
  validator asks, and judges the evidence against logs of its own.
- **Checks against keripy.** CI runs this crate against keripy 1.3.6
  and the newest keripy release, on each pull request and weekly, in
  both directions. This crate's client against a keripy witness: its
  introduction, receipts for an inception, an interaction and a rotation
  over HTTP and for an inception over TCP, the log it replays, its
  receipt query, a key state read from the mailbox, and a message
  forwarded (`/fwd`) to a recipient's mailbox and read back. keripy's
  command line against this crate's witness: an introduction, an
  inception, a rotation and an interaction with receipts read from the
  mailbox; a delegated inception that its delegator approves from the
  mailbox; and the inception of a group of two. Credentials: this crate
  verifies a credential keripy issued, from the stream keripy exports,
  and keripy takes a credential this crate issued. A keripy issuer whose
  only witness is this crate's creates a registry and issues a
  credential, and the witness then serves the registry's events. Not
  checked against keripy: the answer to keripy's query for a registry's
  state (`tsn`), which is checked against keripy's source; and the
  watcher, the registrar, the observer and the ledger registrar, since
  keripy 1.3.6 ships no service of those kinds to run them against.
  Roadmap: "Waiting on others".
- **KERIA and Signify-TS.** CI runs KERIA and Signify-TS against this
  crate's witness, on each pull request and weekly (the `keria` job): the
  versions GLEIF recommends for vLEI issuers (KERIA 0.4.4, which includes
  keripy 1.2.17, with Signify-TS 0.4.1), and the newest KERIA on Docker
  Hub (`gleif/keria`) with the newest Signify-TS on npm. On 21 December
  2026 the newest are KERIA 0.4.7 and Signify-TS 0.4.1.
  [`interop/signify/README.md`](interop/signify/README.md) lists the
  flow. In the same job a Signify wallet takes over an identifier after its
  exit rotation, as keripy does in the `keripy` job
  ([`interop/exit/README.md`](interop/exit/README.md)). Before the job, a person ran them. Two things they do differ
  from the specification, and the witness takes both as keripy does:
  - Signify-TS 0.4.1 writes a rotation's backer threshold as a JSON
    number (`"bt":1`), where the specification makes `bt` a hex string,
    and it writes an inception's as text. A `bt` that is a whole number is
    read as the same count; before this, the witness refused every
    rotation from Signify-TS, so a KERIA identifier with this crate's
    witness could not rotate its keys.
  - KERIA 0.4.4 puts a forwarded message (`/fwd`) in one `PUT` stream
    twice, first with no signatures and then signed. A message refused in
    a stream no longer stops the messages after it; the request is
    refused only when every message in it is. Before this, the signed
    copy behind the unsigned one was never taken.
  Both are in release 0.8.1 of this crate and 0.6.1 of `openkeri-serve`.
  With both, KERIA incepts, interacts, rotates, creates a registry,
  issues, grants and revokes through this crate's witness, and this crate
  verifies KERIA's credential and finds it revoked after the revocation.
  A holder that knows the issuer only by its witness OOBI sends its admit
  to the witness (`/fwd`), and the witness holds it in the issuer's
  mailbox. KERIA 0.4.4 reads no witness mailbox, so the issuer's agent
  never gets it; keripy 1.2.17's witness gives the same result. With the
  issuer's agent OOBI the holder sends the admit to the issuer's agent,
  and the issuer gets it. Parties on KERIA need each other's agent OOBIs
  for IPEX; a witness OOBI is enough to verify the issuer's log. The CI
  job runs the flow this way: the holder takes the issuer's log from the
  witness, and IPEX goes between the agents.
- **Registry events at a witness.** A witness takes the registry events
  (`vcp`, `vrt`, `iss`, `rev`, `bis`, `brv`) an issuer sends it, as
  keripy's witness does, holds each once the issuer's log anchors it, and
  answers keripy's requests for a registry (`GET /query?typ=tel` and the
  query message at the route `tels`). It signs nothing for a registry
  event. keripy's query for a registry's state (the route `tsn`) is
  answered with a reply that holds the registry's state and, where the
  query names a credential the registry holds, a second reply with the
  credential's state, each signed with the witness's key at keripy's
  routes `/tsn/registry/{signer}` and `/tsn/credential/{signer}`. An
  observer holds no key and refuses the query. `http::transaction_states`
  takes the replies in and `tsn::compare` checks them against the
  registries held. For a credential the registry does not hold, the
  registry's state goes back alone.
- **Ledgers.** This crate chooses no ledger: that is for whoever deploys a
  registrar. `ledger` gives the two traits a ledger is reached through,
  the rules an implementation keeps, and a check that runs one against
  them. A registrar writes what it owes on any ledger behind the traits,
  and a log counts a registrar only when its ledger holds the event for
  good. `openkeri-serve` ships one ledger, in a file, as the reference
  implementation; it has one writer and is not a public ledger. How a
  ledger's writers contend and what makes an entry final are the
  ledger's own. A ledger that only its registrar can read is asked
  through the registrar, whose answer is signed with the registrar's key:
  that is the registrar's word and no more.
- **Registries with proofs.** An event of a registry of the ACDC
  specification that the issuer anchored under a Merkle root travels with
  its proof beside the stream, as JSON by sequence number, since CESR has
  no code for a proof: the form is this crate's. Proofs given ahead
  of their events are held in memory, 4096 at most. A blinded update's
  block is not served by a registrar or an observer. That is the
  specification's design: under "Blinded State Disclosure" only the
  discloser the issuer names can unblind the state, from a salt the two
  share or from the block attached to a message such as the credential.
  This crate unblinds both ways (`registry::Registries::disclose` and
  `disclose_with_salt`).

## Limits

- A digest covers the exact bytes of compact JSON. Numbers in a
  credential's attributes are written as `serde_json` writes them, which is
  what keripy writes for the same value in every case tested here; a
  producer in another language should write decimal values as text when in
  doubt.
- CBOR is written with the shortest form of each number, as `ciborium`
  writes it. A decimal value in an event's data may be written shorter
  than another producer writes it, and the digest then differs; write
  decimal values as text when in doubt.
- A credential has no signature of its own. It is proved by its
  registry's event for it, which the issuer's signed log anchors, or by a
  seal of its digest in that log.
- The ACDC specification names the paths at which nonces are derived from
  a salt, and not the function. The crate uses keripy's: Argon2id.
- Count code groups nest at most 32 deep in a frame (`stream::MAX_NESTING`),
  and so do the groups of a native field map. A field map in MessagePack
  nests at most 128 deep, as `serde_json` reads JSON. The specifications set
  no bound; the readers recurse, and a stream nested without end would
  overflow the stack of whatever reads it.
- A signature, receipt or endorsing signature attached twice to one message
  is held, and verified, once.
- A credential's edges are followed at most 16 deep, and to at most 1024
  credentials in all (`verify::MAX_CREDENTIALS`). A credential counts once
  for each path that reaches it. The specification sets no bound. Edges
  that fan out and meet again reach the credentials below them by more
  paths at each level, and a chain past the bound is refused.

## Tests

`cargo test` runs six kinds of test. CI also runs this crate against keripy
1.3.6 itself; [`tests/KERIPY.md`](tests/KERIPY.md) lists each flow it runs in each
direction, and why any is not run.

**keripy's published vectors**, copied into `tests/vectors/` from the test
suite of the reference implementation at release `v1.0.0` (commit
`15b36fd9bac9a214a6bbf1d2f4fa858cae5f7180`, Apache-2.0). Each file names the
tests its entries come from. keripy is not a dependency and does not run in
this crate's tests: the vectors are text.

- Keys, next-key digests, a signature, and every event type, byte for byte.
- A credential, a private credential, and registry events, byte for byte.
- Signed logs as keripy wrote them, read and validated here with none of
  the keys: a single-key log, a log with weighted thresholds through three
  rotations, and a delegated identifier with its delegator.

**ACDC version 2 vectors made with keripy.** A script of this crate's,
`tools/acdc-vectors/acdc_v2_keripy.py`, makes them with keripy 2.1.0.dev3,
pinned with hashes. They are in `tests/data/acdc-v2-keripy/`. They cover each
message type, the expanded and most compact forms, partial and selective
disclosure, and JSON, CBOR, MessagePack and CESR-native. `tests/acdc_v2_keripy.rs`
reads each vector and writes it back byte for byte. CI makes the vectors again
and fails if they change. The README beside them lists where keripy differs
from the specification.

**The same keys everywhere.** `tests/data/same-keys/` holds the keys a salt, a
passkey's secret and a recovery code give. `tests/same_keys.rs` makes each
again. CI checks that the WebAssembly build in Node, and WebCrypto in
Chromium, Firefox, WebKit and Safari, make the same keys
(`tools/same-keys/`).

**The crate's own rules**, each with the failure it exists to catch: a key
that was not committed to, too few receipts, a fork, recovery, an abandoned
identifier, a credential that is not issued or is revoked, a credential
that hangs from one that is, each escrow and what empties it, and a
delegated identifier recovered by its delegator. [`tests/RULES.md`](tests/RULES.md)
matches each of the rules a log enforces, listed above, to the test that
breaks that rule alone, and each rule `openkeri-vlei` holds a vLEI to.

**The examples of the specifications**, copied into `tests/vectors/` as
text: the version 2 events and credentials; for ACDC the registry
events, blinded blocks, compact and disclosed forms, aggregates and
schemas; for KERI the routed messages in JSON and in the native form,
the introductions and the endpoint authorizations (`tests/k4.rs`,
`tests/k6.rs`, `tests/k7.rs`). The Merkle tree is held to the roots of the
Certificate Transparency reference test data (`tests/merkle.rs`).

**Properties and limits.** `tests/properties.rs` holds properties over
generated inputs: encodings read back as themselves, a log replayed in any
order reaches the same state, a changed credential never verifies, and a
stale reply never replaces a newer one. `PROPTEST_CASES` sets how many
cases each tries. `tests/limits.rs` holds the largest count code, the
deepest nesting, the longest stream and the fullest escrow; its full-size
tests are ignored in a debug build. `tests/fuzz_findings.rs` holds what the
fuzz targets found. The targets themselves are in `fuzz/`: see
[`fuzz/README.md`](fuzz/README.md) to run one or reproduce a finding.

**Repeatable builds.** CI builds the WebAssembly package and the recovery
page twice, at two paths, and fails unless both builds are the same bytes.
Anyone can build a release again and compare it with its `SHA256SUMS.txt`:
see [`tools/repeatable/README.md`](tools/repeatable/README.md).

## Use

```rust
use openkeri::event::{incept, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};

let now = Signer::from_seed(&[1; 32], true);
let next = Signer::from_seed(&[2; 32], true);
let icp = incept(&Inception::single(&now.public_key(), &key_digest(&next.public_key())))?;
let signature = now.sign_indexed(&icp.raw, 0);

let mut log = Log::new();
log.process(Message::new(icp, vec![signature]))?;
# Ok::<(), openkeri::Error>(())
```

From a host that is not Rust, `api::call(operation, arguments)` takes and
returns JSON; `src/api.rs` lists the operations. A party that keeps state
is opened with `party.open` and named by the number it answers with; its
records come out with `party.export` and go back in with `party.open`.
Handles belong to the thread that opened them. Build it to WebAssembly
with:

```sh
cargo build --release --target wasm32-unknown-unknown --features wasm
```

The sibling crate `openkeri-json` is the same function with the operations of
the sibling crates added: did:webs and the Trust Spanning Protocol. See
[`openkeri-json/README.md`](openkeri-json/README.md). From C, and from each
language that calls C, the sibling crate `openkeri-c` gives that function as a
shared library, a static library and a header. See
[`openkeri-c/README.md`](openkeri-c/README.md). Packages for other languages
are in [`packages`](packages/README.md).

A controller works from the command line with the sibling crate
`openkeri-cli`, whose binary is `openkeri`: it makes and rotates
identifiers with keys sealed under a passcode, and gives out and takes in
their logs. See [`openkeri-cli/README.md`](openkeri-cli/README.md).

## vLEI

This crate verifies a chain of credentials and does not know what the chain is
for. The sibling crate `openkeri-vlei` decides whether a credential is a valid
vLEI: the type, the chain that type must have, the LEI, the person and the role,
the rules section, revocation, and how the issuers keep their keys, by GLEIF's
governance framework. The caller names the root. The answer names each rule and
the first that failed. `openkeri vlei verify` does the same from the command line.

A chain issued with GLEIF's current scripts is refused, since the rules sections
they write state a wrong digest.
[`openkeri-vlei/README.md`](openkeri-vlei/README.md#what-a-production-vlei-must-have)
lists what a production vLEI must have to be valid.

## Trust Spanning Protocol

This crate seals and opens the ciphers of the Trust Spanning Protocol and does
not know its messages. The sibling crate `openkeri-tsp` makes and opens the
protocol's direct messages: the envelope, the cipher or the payload in the
clear, and the signatures. It also forms and ends relationships: the invite,
the accept, the decline and the referral, with a table that takes an
application message only from a sender whose invite was taken. A sender is a
KERI identifier, with every signing key of its log held to the log's
threshold, or a `did:peer:4`. It nests a message inside another, which hides a
second pair of identifiers, forms a relationship there, sends a message over
a route of intermediaries, and is the intermediary for others. It reproduces
the ten Ed25519 messages of the protocol's Appendix A byte for byte. In CI it
exchanges messages both ways with `tsp_sdk`, the protocol's reference
implementation: each of the two forms and ends a relationship the other
began, accepts a nested relationship the other invited, and sends the other's
routed message on.

These are its three stages. The protocol's post-quantum suite, ML-DSA-65
signatures and HPKE with the hybrid KEM MLKEM768-X25519, is an experiment
there behind the same flag as above, for `did:peer:4` (roadmap row K27).
No other build has it.

A second sibling crate, `openkeri-tsp-net`, sends and receives those messages
over TCP, TLS, HTTP and HTTPS. The protocol's text defines no transport, so
the forms on the wire are `tsp_sdk`'s, and CI exchanges messages over the
wire with it both ways. [`openkeri-tsp-net/README.md`](openkeri-tsp-net/README.md)
has the forms and the rules a peer is held to.
[`openkeri-tsp/README.md`](openkeri-tsp/README.md) has the guide, the rules a
message is held to, and the points where the protocol's text is silent and the
choice is this crate's.

## did:webs

This crate verifies a log and has no DID method. The sibling crate
`openkeri-webs` builds the `did:webs` method (Trust over IP, draft v0.10.3): a
KERI identifier with a web address in front of it, whose DID document a
resolver derives from the log and does not take on trust from the web server.
It reads and writes an identifier, derives the
document and its metadata from a log, and transforms a document between its
`did:webs` and `did:web` forms. It makes the designated aliases credential,
writes the two files a controller publishes, and resolves an identifier from
the bytes of the two files, by the eight steps of the specification. It makes
the examples of the specification again byte for byte, where they compute. The
sibling crate [`openkeri-webs-net`](openkeri-webs-net/README.md) fetches the
two files over HTTPS only and serves them, follows an identifier that moved
to another address, and fails where two addresses of one identifier serve two
histories. `openkeri did webs` in the command line designates, publishes and
resolves. CI exchanges files with the reference implementation in both
directions (roadmap row K28).
[`openkeri-webs/README.md`](openkeri-webs/README.md) has the guide, what is
refused, and the points where the specification is silent or its examples
differ.
