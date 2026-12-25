# Results: the protocol's vectors, an exchange with tsp_sdk, and the rules of openkeri-tsp

What was checked in openkeri-tsp, with the command for each result and what the check does not show. 25
December 2026. These are the checks of the project itself, and not an independent audit.

The crate makes and opens direct messages of the Trust Spanning Protocol (Trust over IP, Release 1.0). This is
its first stage. The [guide](README.md#what-this-stage-does-not-do) lists what is not built.

## The protocol's own test vectors

**Result: each of the three direct messages of Appendix A is made again byte for byte, and each of the ten
messages signed with Ed25519 verifies and opens to the payload the appendix gives.** The vectors are read from
the file the reference implementation generates them into ([`tests/data/README.md`](tests/data/README.md)).

| What | Result | Command |
|---|---|---|
| The seven identifiers with Ed25519 and X25519 keys | each resolves to the keys the file gives, and the same keys and endpoint give the same `did:peer:4`, document and all | `cargo test -p openkeri-tsp --test vectors` |
| The three direct messages: under the sealed box, under HPKE, signed only | made again from the keys and the 32 bytes of the one-time key, each is the appendix's message byte for byte | the same |
| The ten messages signed with Ed25519: those three, five relationship messages, a nested and a routed message | the signature verifies, the cipher opens, and the payload is the one the file gives | the same |
| The seven of those ten that are not application messages | the type is named and `Payload::application` refuses it | the same |
| The message and the two identifiers with ML-DSA-65 and MLKEM768-X25519 keys | refused: those algorithms are not built | the same |

### Limits

- The vectors of the appendix come from the reference implementation. They show that this crate and that
  implementation agree, and not that either is right where the text could be read two ways.
- The relationship, nested and routed messages are opened as far as the payload group. Their fields are not
  read.

## The exchange with tsp_sdk

The `tsp` job of CI builds `tsp_sdk` (OpenWallet Foundation Labs) from commit `2b708069b7` with its own lock
file, and runs [`tools/tsp/exchange.rs`](../tools/tsp/exchange.rs) inside it. None of `tsp_sdk` is in this
repository's lock files.

| What | Result | Command |
|---|---|---|
| The same keys in both | from the keys `tsp_sdk` made, this crate makes the same two `did:peer:4` identifiers, character for character | `cargo test -p openkeri-tsp --test tsp_sdk -- --ignored` (the `tsp` job) |
| Four messages made by `tsp_sdk`: two under HPKE, one of them with no bytes, one in a sealed box, one signed only | this crate verifies and opens each to the bytes that went in, and refuses each under the other party's keys | the same |
| Ten messages made by this crate: under each cipher, signed only with and without a receiver, with padding of 1, 2 and 300 bytes, with no bytes, and with 20,000 bytes | `tsp_sdk` verifies and opens each to the bytes that went in, and reads the cipher this crate used | `cargo run -p tsp_sdk --example openkeri_exchange -- check FILE` (the `tsp` job) |

**Result: each side read every message of the other.** These rows are from the `tsp` job on Linux
(`ubuntu-latest`), at commit `848ee2f`, and from a run on macOS (Apple silicon) with `tsp_sdk` built there from
the same commit. The job repeats the exchange on each change.

### Limits

- `tsp_sdk` signs with one key, so no message with several signatures is exchanged with it. Those are checked
  only by this crate's own tests.
- Both sides use `did:peer:4`. `tsp_sdk` at that commit has no KERI identifier, so the form this crate writes
  one in (`urn:keri:`) and the key it seals to are checked against the protocol's text and nothing else.

## Each rule

**Result: each rule a message is held to refuses a message that breaks it.** The guide lists the rules
([What a message is held to](README.md#what-a-message-is-held-to)). Each test starts from a good message and
changes one part of it, and names the reason for the refusal.

| What | Command |
|---|---|
| 12 tests of the envelope, the payload, the signature group, the receiver, the sender field and the application payload, with the form of an identifier | `cargo test -p openkeri-tsp --test refusals` |
| 7 tests with a KERI identifier of three keys under a weighted threshold: any two sign, one alone is refused by sender and by receiver, a rotation changes the keys that sign and the key that opens | `cargo test -p openkeri-tsp --test keri` |
| 4 tests of `did:peer:4`: the hash, the size, and which documents are read | `cargo test -p openkeri-tsp --test peer` |
| 2 tests inside the crate of base58 and of what follows the hash | `cargo test -p openkeri-tsp --lib` |
| The two examples of the guide, built and run | `cargo test -p openkeri-tsp --doc` |

One test is the attack the sender field is there for. Mallory lifts Alice's cipher to Bob into an envelope of
her own and signs it. Under HPKE the cipher does not open, since it is bound to the envelope's sender. Under
the sealed box it opens, and the sender field names Alice, so the message is refused.

## Generated inputs

**Result: every generated message opened to the bytes that went in, and no changed message opened.**

| What | Command |
|---|---|
| 96 cases for each of eight properties | `cargo test -p openkeri-tsp --test properties` |

- A message made with one to four keys, any threshold, either cipher or none, any body up to 1,500 bytes and
  any padding up to 700 opens to the same bytes, and the signatures name the keys that signed.
- A message with one bit changed anywhere, cut short anywhere, with bytes after it, or with its halves the
  other way round is refused.
- Random bytes, and random bytes after a good start, are refused without a panic.
- An identifier made by the grammar is read, and one with a stray character is not.
- A `did:peer:4` reads back as its keys, and one with a changed character is refused.

## Fuzzing

The fuzz target `tsp_message` reads its input as a message in bytes and in text, as an identifier and as a
`did:peer:4`. It stops on a panic, and on a message that opens and that its world did not sign: it counts the
signed part from the end of the input itself, and compares it byte for byte with the four messages the world
made ([`fuzz/README.md`](../fuzz/README.md)).

| What | Result | Command |
|---|---|---|
| The target on its seeds and on changed copies of them | pass | `cargo test --manifest-path fuzz/Cargo.toml` |
| 61 seconds under libFuzzer, from the seeds | 1,722,788 runs, no finding | the `fuzz.yml` workflow, at commit `848ee2f`; it runs each target for a short time on each change, and for 24 hours each week (`fuzz-long.yml`) |

## Dependencies

openkeri-tsp depends on `openkeri` with the features `hpke` and `sha2`, on `serde_json` and on `zeroize`. It
adds no crate to the lock file: all three are in the build of `openkeri` already. It has no `unsafe` code and
no build script.

## What was not checked

- No one outside the project has reviewed this crate.
- Timing was not measured. Signatures and ciphers are openkeri's and the crates under it.
- The parts of the protocol this stage does not build.
