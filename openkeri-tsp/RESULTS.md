# Results: the protocol's vectors, an exchange with tsp_sdk, and the rules of openkeri-tsp

What was checked in openkeri-tsp, with the command for each result and what the check does not show. 25
December 2026. These are the checks of the project itself, and not an independent audit.

The crate makes and opens direct messages of the Trust Spanning Protocol (Trust over IP, Release 1.0), and
forms and ends the relationships they are sent in. It nests a message inside another, sends one through
intermediaries, and is the intermediary for others. These are its three stages. The
[guide](README.md#what-is-not-built) lists what is not built.

## The protocol's own test vectors

**Result: each of the ten messages of Appendix A that are signed with Ed25519 is made again byte for byte,
verifies, and opens to the payload the appendix gives: three direct messages, five relationship messages, a
nested and a routed message.** The vectors are read from
the file the reference implementation generates them into ([`tests/data/README.md`](tests/data/README.md)).

| What | Result | Command |
|---|---|---|
| The seven identifiers with Ed25519 and X25519 keys | each resolves to the keys the file gives, the address read from its document is the one the file gives, and the same keys and endpoint give the same `did:peer:4`, document and all | `cargo test -p openkeri-tsp --test vectors` |
| The three direct messages: under the sealed box, under HPKE, signed only | made again from the keys and the 32 bytes of the one-time key, each is the appendix's message byte for byte | the same |
| The ten messages signed with Ed25519: those three, five relationship messages, a nested and a routed message | the signature verifies, the cipher opens, and the payload is the one the file gives | the same |
| The five relationship messages: an invite under each cipher, a referral, an accept, a decline | made again from the keys, the nonce and the 32 bytes of the one-time key, each is the appendix's message byte for byte. Read, each gives the digest, the nonce and the new identifier the file gives, and the referral's signature verifies under the new identifier's keys | the same |
| The nested and the routed message | made again from the keys and the two one-time keys of each, the outer one and the inner one, each is the appendix's message byte for byte. Read, the nested one has no hops and the routed one the hop the file gives, and the inner message of each verifies under its own sender and opens to the bytes the file gives | the same |
| The seven of those ten that are not application messages | the type is named and `Payload::application` refuses it | the same |
| The message and the two identifiers with ML-DSA-65 and MLKEM768-X25519 keys | refused in an ordinary build, which does not have those algorithms. With the experiment built they are read: [the post-quantum suite](#the-post-quantum-suite-an-experiment-behind-a-flag) | the same |

### Limits

- The vectors of the appendix come from the reference implementation. They show that this crate and that
  implementation agree, and not that either is right where the text could be read two ways.
- The appendix gives the one-time key of the outer message of the nested and the routed vector and not of
  the inner one. The two inner keys were printed from the reference implementation's generator, which
  draws them from a seeded source ([`tests/data/README.md`](tests/data/README.md) has the program). With
  them the whole message comes out byte for byte, which no other key would give.
- The appendix has no accept of a referral, no padding message, no invite with a reply path, and no invite
  or accept of a nested relationship. Those are checked against the text and, for the padding message and
  the nested relationship, in the exchange below.

## The exchange with tsp_sdk

The `tsp` job of CI builds `tsp_sdk` (OpenWallet Foundation Labs) from commit `2b708069b7` with its own lock
file, and runs [`tools/tsp/exchange.rs`](../tools/tsp/exchange.rs) inside it. None of `tsp_sdk` is in this
repository's lock files.

| What | Result | Command |
|---|---|---|
| The same keys in both | from the keys `tsp_sdk` made, this crate makes the same two `did:peer:4` identifiers, character for character | `cargo test -p openkeri-tsp --test tsp_sdk -- --ignored` (the `tsp` job) |
| Four messages made by `tsp_sdk`: two under HPKE, one of them with no bytes, one in a sealed box, one signed only | this crate verifies and opens each to the bytes that went in, and refuses each under the other party's keys | the same |
| Ten messages made by this crate: under each cipher, signed only with and without a receiver, with padding of 1, 2 and 300 bytes, with no bytes, and with 20,000 bytes | `tsp_sdk` verifies and opens each to the bytes that went in, and reads the cipher this crate used | `cargo run -p tsp_sdk --example openkeri_exchange -- check THEIRS OURS ANSWERS` (the `tsp` job) |
| An invite from a `tsp_sdk` store, accepted by this crate | this crate verifies the invite's digest, which is the one `tsp_sdk` kept. `tsp_sdk` takes this crate's accept, and holds the pair as related in both directions | both commands |
| Under that relationship | `tsp_sdk`'s store takes this crate's application message, its padding message and its generic control message, and gives the last as a control message and not as an application message. This crate's table takes `tsp_sdk`'s application message and its generic control message, each as its own type | both commands |
| The end of that relationship, made by `tsp_sdk` | this crate's table removes the relationship, names the digest to answer with, and takes no further application message | the first command |
| A second invite from a `tsp_sdk` store, declined by this crate | `tsp_sdk` takes the decline and holds the pair as unrelated | the second command |
| An invite from this crate to a `tsp_sdk` store that has not seen the sender, whom the invite names by the long form of its `did:peer:4` | `tsp_sdk` resolves the sender, verifies the invite's digest and accepts. This crate's table takes the accept, and the relationship stands in both directions | both commands |
| An invite of a nested relationship from this crate, inside the first relationship | `tsp_sdk` resolves the new identifier from the invite, finds the digest this crate holds, and accepts from a new identifier of its own. This crate's table resolves that identifier from the accept and holds the nested pair as related in both directions. It then takes `tsp_sdk`'s application message of the nested relationship | both commands |
| An invite of a nested relationship from a `tsp_sdk` store | this crate's table resolves the new identifier and finds the digest `tsp_sdk` kept, and accepts from a new identifier. `tsp_sdk` takes the accept, and then this crate's application message of the nested relationship, from that identifier | both commands |
| A routed message from one `tsp_sdk` store to another, through this crate | this crate's table gives the next hop, with no hop after it, and makes the message for it without reading what it passes on. The table is the same after as before. The `tsp_sdk` store at the end takes that message and opens the inner one to the bytes its source sealed | both commands |
| A routed message from this crate to this crate, through a `tsp_sdk` store | `tsp_sdk` gives the same next hop and sends the message on. This crate's table at the end takes it as a nested message from the intermediary, and the inner one, verified under its source's keys, is the bytes that went in | both commands |

**Result: each side read every message of the other, each formed and ended a relationship the other began,
each accepted a nested relationship the other invited, and each sent the other's routed message on.** These
rows are from the `tsp` job on Linux (`ubuntu-latest`), which passed at commit `68997ff`, and from a run on
macOS (Apple silicon) with `tsp_sdk` built there from the same commit of `tsp_sdk`. The generic control
message was exchanged in the job at commit `7799722`, and on macOS. The job repeats the whole
exchange on each change.

`tsp_sdk` names a `did:peer:4` by its long form in the invite that introduces it. The first run of the
exchange refused that invite, since this crate then read only the short form as a sender. It now reads and
writes the long form in an invite or an accept ([the guide](README.md#a-didpeer4-the-receiver-has-not-seen)).

### Limits

- `tsp_sdk` signs with one key, so no message with several signatures is exchanged with it. Those are checked
  only by this crate's own tests.
- No referral is exchanged with `tsp_sdk`, and no pair of invites sent at the same time. The appendix's
  referral is made again byte for byte, and the rest is checked only by this crate's own tests.
- The parties of the nested and the routed exchange are set as related in each store and table, and not by
  messages: forming a relationship is what the rows above them exchange.
- No relationship is formed over a route with `tsp_sdk`, and no invite with a reply path is exchanged. At
  that commit a comment in `tsp_sdk` has its public functions refusing a routed message that forms a
  relationship. That part is checked against the text and by this crate's own tests.
- One intermediary is between the two ends in each routed exchange. Two, and a route of the destination's
  own hops, are checked only by this crate's own tests.
- No nested relationship inside a nested one is exchanged with `tsp_sdk`, and no decline of a nested invite.
  The text is silent on that decline ([the guide](README.md#where-the-text-is-silent)).
- Both sides use `did:peer:4`. `tsp_sdk` at that commit has no KERI identifier, so the form this crate writes
  one in (`urn:keri:`) and the key it seals to are checked against the protocol's text and nothing else.

## Each rule

**Result: each rule a message is held to refuses a message that breaks it.** The guide lists the rules
([What a message is held to](README.md#what-a-message-is-held-to)). Each test starts from a good message and
changes one part of it, and names the reason for the refusal.

| What | Command |
|---|---|
| 12 tests of the envelope, the payload, the signature group, the receiver, the sender field and the application payload, with the form of an identifier | `cargo test -p openkeri-tsp --test refusals` |
| 17 tests of relationships: a generic control message, which is taken only under a relationship and only sealed, read by its own reader and no other, and held to its layout; an application message before any invite, an accept that answers no invite that waits, a decline that names no digest of the relationship, a second and a replayed invite, two invites at once, a referral with and without a relationship and with a signature that does not verify, a relationship message in the clear, the layout and the digest of each message, the long form of a `did:peer:4`, identifiers with three keys, and a referral that a store wrote by its parts (`Referral::signed`) and read back (`Referral::kept`), which is the same referral and is accepted | `cargo test -p openkeri-tsp --test relationships` |
| 6 tests of nested messages: a nested relationship formed inside one that stands and used nowhere else, the form of its invite and its accept, a nested message from a sender with no relationship, nesting inside a nested relationship down to the limit of depth and refused past it, a referral inside a nested relationship, and what an ended nested relationship leaves | `cargo test -p openkeri-tsp --test nested` |
| 9 tests of routed messages: a relationship formed over a route of two intermediaries and answered over the way back, which is made from the reply path and refused where no path is kept or no hop of ours is given, a nested relationship over a route that the intermediaries cannot read, one intermediary for both ends, the form of a route, with an identifier twice, the identifier it starts from, and the destination before its end each refused, an intermediary that invites a public next hop and then sends on, an intermediary that sends on only to a neighbour and keeps nothing, a destination that verifies the inner sender itself, whoever its intermediary is, the layout of a hop list, and a referral with a reply path | `cargo test -p openkeri-tsp --test routed` |
| 7 tests with a KERI identifier of three keys under a weighted threshold: any two sign, one alone is refused by sender and by receiver, a rotation changes the keys that sign and the key that opens | `cargo test -p openkeri-tsp --test keri` |
| 5 tests of `did:peer:4`: the hash, the size, which documents are read, and the transport address, which is the `uri` of exactly one service of type `tsp` | `cargo test -p openkeri-tsp --test peer` |
| 2 tests inside the crate of base58 and of what follows the hash | `cargo test -p openkeri-tsp --lib` |
| The five examples of the guide, built and run | `cargo test -p openkeri-tsp --doc` |

One test is the attack the sender field is there for. Mallory lifts Alice's cipher to Bob into an envelope of
her own and signs it. Under HPKE the cipher does not open, since it is bound to the envelope's sender. Under
the sealed box it opens, and the sender field names Alice, so the message is refused.

After each refusal of a relationship message the tests compare the table with what it was before. Three
replays are among them: an accept captured from a relationship that has ended is refused after the two form
another, a decline sent twice is refused the second time, and the invite that formed a relationship, sent
again while it stands, is verified and changes nothing.

## Generated inputs

**Result: every generated message opened to the bytes that went in, and no changed message opened.**

| What | Command |
|---|---|
| 96 cases for each of fifteen properties | `cargo test -p openkeri-tsp --test properties` |

- A message made with one to four keys, any threshold, either cipher or none, any body up to 1,500 bytes and
  any padding up to 700 opens to the same bytes, and the signatures name the keys that signed.
- A message with one bit changed anywhere, cut short anywhere, with bytes after it, or with its halves the
  other way round is refused.
- Random bytes, and random bytes after a good start, are refused without a panic.
- An identifier made by the grammar is read, and one with a stray character is not.
- A `did:peer:4` reads back as its keys, and one with a changed character is refused.
- A relationship formed with any nonce, any padding and either cipher on each side stands under the same two
  digests on both sides, and ends on both.
- An invite, an accept, a decline or a padding message with one bit changed anywhere is refused and changes no
  table. Whole again, it is taken.
- Any fields after the type and the sender field of a relationship payload, signed and sealed as a good one,
  are read or refused without a panic, and a table takes none of them but a padding message.
- A nested or routed message with any hops up to the limit, any padding and either cipher on each layer
  opens to the same hops and the same inner message.
- A nested message with one bit changed anywhere is refused and changes no table. Whole again, it is taken.
- Any fields after the type and the sender field of a nested or routed payload, signed and sealed as a good
  one, are read or refused without a panic, and change no table.
- A routed message arrives whole through any number of intermediaries from one to six, and no intermediary's
  table changes.

## Fuzzing

The fuzz target `tsp_message` reads its input as a message in bytes and in text, as an identifier and as a
`did:peer:4`, for its keys and for its transport address. It stops on a panic, and on a message that opens and that its world did not sign: it counts the
signed part from the end of the input itself, and compares it byte for byte with the nine messages the world
made, five of them relationship messages ([`fuzz/README.md`](../fuzz/README.md)).

A changed message does not verify, so that target does not reach the readers of a payload's fields. The target
`tsp_payload` does: it signs and seals a payload whose fields are its input, as the sender would, and reads it
as the receiver. It stops on a panic, on a payload read by the reader of another type, on a table with no
relationships that takes anything but an invite or a padding message, and on a refusal that changes the table.

| What | Result | Command |
|---|---|---|
The target `tsp_hop` does the same for a nested or routed payload: its input is the hop list, the padding
and the message inside. The receiver's table has the sender as a neighbour. The target takes what is inside
down to the limit of depth. It stops on a panic, on a message taken at the bottom that its world did not
make, and on any change to the table.

| What | Result | Command |
|---|---|---|
| The three targets on their seeds and on changed copies of them | pass | `cargo test --manifest-path fuzz/Cargo.toml` |
| `tsp_message`, 61 seconds under libFuzzer, from the seeds | 2,884,225 runs, no finding | the `fuzz.yml` workflow, at commit `6519bfa`; it runs each target for a short time on each change, and for 24 hours each week (`fuzz-long.yml`) |
| `tsp_payload`, its first run under libFuzzer | one finding after 3 seconds, in the target and not in the crate: the target cut its input inside a character of two bytes. The target is fixed and the input is kept ([finding 11](../fuzz/README.md#findings)) | the same workflow, at commit `bfd1437` |
| `tsp_payload`, fixed, 61 seconds under libFuzzer, from the seeds | 67,845 runs, no finding | the same workflow, at commit `6519bfa` |
| `tsp_hop`, its first run: 61 seconds under libFuzzer, from the seeds | 31,989 runs, no finding | the same workflow, at commit `68997ff` |

## The post-quantum suite, an experiment behind a flag

**Result: with the flag, the two identifiers and the message of Appendix A that have post-quantum keys
resolve, verify and open, and messages of the suite cross both ways with `tsp_sdk`. Without the flag, every
build refuses them.** 25 December 2026, with rustc 1.98.0 on macOS, on the change that added the module `pq`
(feature `pq` with `--cfg openkeri_unstable`; roadmap row K27). The commands below are run with
`RUSTFLAGS="--cfg openkeri_unstable"` and `--features pq`.

| Check | Result | Command |
|---|---|---|
| The two identifiers of Appendix A with an ML-DSA-65 key and a key of the hybrid KEM | each resolves to the keys the file gives; the seed in the file gives the encryption key in the file, a known answer for the KEM's key generation; and the same keys and endpoint give the same `did:peer:4`, document and all | `cargo test -p openkeri-tsp --test pq the_identifiers` |
| The message of Appendix A between them (`direct-hpke-base-pq`) | the ML-DSA-65 signature verifies, the cipher opens with the receiver's seed, and the payload under it is the one the file gives. It does not open with another seed | `cargo test -p openkeri-tsp --test pq the_message` |
| Messages between two identifiers of the suite, and between one of them and one with Ed25519 and X25519 keys, each way: sealed, and signed only | each opens; the signature is of the sender's kind and the KEM of the receiver's; the same 32 bytes give the same message | `cargo test -p openkeri-tsp --test pq messages_cross` |
| A relationship formed and used, a nested message, and an invite routed through an intermediary, all between identifiers of the suite | each is taken as with the other keys | `cargo test -p openkeri-tsp --test pq a_relationship` |
| The signature: twice in its group, beside a signature with an index, one character changed, another key's, the other algorithm's under each kind of key, and under the indexed code that pull request 88 proposes | each refused | `cargo test -p openkeri-tsp --test pq an_ml_dsa_signature` |
| The keys: an ML-DSA-65 key among several, a hybrid key of another length or out of range, a private key that is not a seed of 32 bytes | each refused | `cargo test -p openkeri-tsp --test pq keys_are_held` |
| The KEM: a sealed box to a hybrid key, made or received; an X25519 cipher to the holder of a hybrid key and the reverse | each refused | `cargo test -p openkeri-tsp --test pq the_kem` |
| The cipher: one character changed in the encapsulated key, in the ciphertext and in the tag, each signed anew; the same cipher under another receiver in the envelope | none opens | `cargo test -p openkeri-tsp --test pq a_changed_cipher` |
| A `did:peer:4`: either key of either kind; a key of the right prefix and the wrong size; the multicodec table's own code for ML-DSA-65; the two prefixes exchanged | read, and each of the last three refused | `cargo test -p openkeri-tsp --test pq a_did_peer` |
| A KERI identifier whose log has an ML-DSA-65 key | refused | `cargo test -p openkeri-tsp --test pq a_keri_identifier` |
| Generated inputs, 24 cases each: any body, padding, one-time bytes and pair of parties; any one bit of a message changed | each message opens to the bytes that went in, and no changed message opens | `cargo test -p openkeri-tsp --test pq any_` |
| The crate's whole suite with the experiment built | 96 tests pass, none fail, 6 are ignored (the five exchanges with `tsp_sdk`, which need its files, and the example of the guide's section on the suite, which an ordinary build cannot compile) | `cargo test -p openkeri-tsp --features pq` |
| The fuzz crate with the experiment built: its 14 tests, among them `tsp_message` on the messages and the long form of a second world with these keys, and on changed copies | pass | `cargo test --manifest-path fuzz/Cargo.toml --features pq` |
| `tsp_sdk` at commit `2b70806`, both ways. Each side made its own identifiers and gave the other their long forms. This crate to `tsp_sdk`: three sealed messages between identifiers of the suite, one of them empty, a signed one, one with an ML-DSA-65 signature to an X25519 key, and one with an Ed25519 signature to a hybrid key. `tsp_sdk` to this crate: one of each of those four kinds | each side resolved the other's identifiers and read every message of the other: 5 and 4 | `tools/tsp/pq.rs` inside a checkout of `tsp_sdk`, and `cargo test -p openkeri-tsp --features pq --test tsp_sdk_pq -- --ignored`; the `tsp` job of CI runs both on each change |
| An ordinary build | the two identifiers are refused as having no Ed25519 key, and the message as signed under a code that is not read | `cargo test -p openkeri-tsp --test vectors` |

### Limits

- **The code is provisional in the text itself.** `1AAQ` and its place in the signature group may change:
  pull request 88 of the protocol's repository, open on 25 December 2026, would move the signature to a code
  with an index. keripy's table gives `1AAQ` to another primitive. The KEM's HPKE entry is an
  Internet-Draft. A message of the suite is read by this crate with the flag and by `tsp_sdk` at that
  commit, and that is all that was shown.
- **The appendix's message was read, not made again.** The file gives no randomness for its encapsulation, and
  its signing key is in an expanded form that openkeri does not import: a signer here is made from a seed.
- **No known answer from outside for an encapsulation.** The test vectors of the KEM's draft were not run
  here; the crate `hpke` runs them in its own tests. What was shown is that `tsp_sdk` opens what this crate
  seals, and the reverse.
- **`tsp_sdk` rests on the same crates**: `hpke` (0.14 there, 0.15 here), `x-wing`, `ml-kem` and `ml-dsa`
  (a release candidate there). The exchange shows that the two agree on the protocol around them, and not
  that the crates are right. For ML-DSA-65, openkeri's own results have NIST's and Wycheproof's vectors.
- **Only direct messages were exchanged with `tsp_sdk` in this suite.** Relationships, nested and routed
  messages with these keys were tested between two tables of this crate. Nothing in them depends on the
  kind of key.
- **Only `did:peer:4`.** A KERI identifier with these keys is refused, and no other method is resolved.
- **The form of a hybrid key outside a message is this crate's own**, as are the 64 bytes of an
  encapsulation made from the caller's 32, and the refusal of an X25519 share that contributes nothing
  ([guide](README.md#the-post-quantum-suite-an-experiment)).
- **The crates `ml-dsa`, `ml-kem` and `x-wing` were never independently audited**, by their READMEs. Timing
  was not measured.
- The exchange with `tsp_sdk` was run on macOS before the change was pushed. A libFuzzer run of
  `tsp_message` with the suite is the `unstable` job of the `fuzz.yml` workflow, and no figure of it is
  recorded here yet.

## Dependencies

openkeri-tsp depends on `openkeri` with the features `hpke`, `sha2` and `blake2`, on `serde_json` and on `zeroize`. It
adds no crate to the lock file: all three are in the build of `openkeri` already. It has no `unsafe` code and
no build script.

With the experiment built, `openkeri` brings in `ml-dsa` and `module-lattice`, and `hpke` brings in `ml-kem`,
`x-wing`, `kem` and `turboshake`. No build without `--cfg openkeri_unstable` has any of the six
([`DEPENDENCIES.md`](../DEPENDENCIES.md)).

## What was not checked

- No one outside the project has reviewed this crate.
- Timing was not measured. Signatures and ciphers are openkeri's and the crates under it.
- The parts of the protocol that are not built.
- A store of relationships other than the one in memory. A program that keeps them elsewhere implements the
  `Relationships` trait, and nothing here tests such a store.
