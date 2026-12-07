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

- **The specifications**, as read on 6 December 2026. All three carry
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
  and the row says so.
- **keripy's test vectors.** Release `v1.0.0` for the version 1 formats
  (already in `tests/vectors/`). For version 2, a later release is needed:
  the recommendation is the first keripy release whose own tests write the
  version 2 version string (`KERICAACAAJSON`) for events and `ACDCCAACAA`
  for credentials, pinned by commit when row K4 opens. This is a
  recommendation, not yet a decision. The vectors are text; keripy is not a
  dependency.

## Where the crate stands

What the crate builds today is keripy's version 1 practice. The
specifications' current text is version 2, which the crate does not yet
read or write.

| specification | requirements | done | partial | missing |
|---|---|---|---|---|
| KERI | 210 | 75 | 48 | 87 |
| CESR | 113 | 16 | 28 | 69 |
| ACDC | 167 | 18 | 43 | 104 |

Two ACDC requirements are out of scope and are counted in none of the three
columns.

## Rows

| row | builds | status |
|---|---|---|
| K0 | Read the three specifications clause by clause; write the conformance table; correct this roadmap | done |
| K1 | Rules the crate breaks today. A witness must have a non-transferable key. An event that is read is held to the field set and field order. An edge is held to the default rule that the issuer of a credential is the recipient of the credential its edge names. An edge the crate cannot read is reported, not skipped. The credential an edge names is matched by its digest. Receipt messages (`rct`) are processed, not only written | built, with a test for each in `tests/k1.rs`; in no release yet |
| K2 | CESR framing complete. The size of every primitive and indexed code, so any of them is carried whether or not its algorithm is built. Both count code tables, chosen by the genus and version code: version 1.00 from keripy, version 2.00 from the specification. Both forms of the version string. Large counts. The binary domain. A stream reader for JSON, CBOR, MessagePack and CESR in one stream. Groups for transport and the Trust Spanning Protocol are framed and carried, not acted on | built, with tests in `tests/k2.rs`; in no release yet |
| K3 | Other algorithms behind the codes: keys, signatures and digests, and the encryption keys and ciphers. ECDSA on secp256k1 and secp256r1; the nine digest codes, in SAIDs, next-key commitments and identifiers; X25519 keys and sealed boxes. Ed448, X448 and the HPKE ciphers are carried and not computed | built, with tests in `tests/k3.rs`; in no release yet. Ed448 and X448 wait on a decision: the only crate that signs with Ed448 is a pre-release |
| K4 | The version 2 formats. Key events with the version 2 fields. The ACDC 2.0 credential: the registry reference `rd`, the digest over the most compact form, the message type. The CESR-native serialization. The version 1 formats stay as a second reader and writer, for keripy's vectors and for existing logs | built, with tests in `tests/k4.rs` against the examples of the KERI and ACDC specifications; in no release yet. The routed messages take their version 2 and native forms in K7, and the section messages, the registry messages and a list aggregate in K6 |
| K5 | The key event log complete. The first-seen number and replay. Every kind of seal. Nested weighted thresholds. Sequence numbers to 128 bits. Every configuration trait. Receipts from validators with rotating keys. The two escrows the specification asks for, and keripy's others. Recovery of a delegated identifier by its delegator. Local and remote events | built |
| K6 | ACDC complete, on the version 2 shape. Compact and partly disclosed forms. Each section by its own digest. Schema validation. Edge operators and edge groups. Selective disclosure and blinded attributes. Issuance with no registry. The registry the specification defines (`rip`, `upd`, `bup`) with blindable state. Bulk issuance. Nonces derived from a salt | built, with tests in `tests/k6.rs` against the examples of the ACDC specification; in no release yet. The Merkle-root forms, which the specification makes optional, are not built |
| K7 | Messages: query, reply, prod, bare, exchange and exchange transaction inception, with the acceptance rules for a reply. Endpoint and location records. Introductions by URL (OOBI) as data. Key state notices, from keripy | built, with tests in `tests/k7.rs` against the examples of the KERI specification; in no release yet. A message that cannot be checked yet is handed back to wait; the crate keeps no escrow for routed messages |
| K8 | Protocols as state machines. The witness's part and witness agreement. The delegator's approval. Multi-signature group coordination, from keripy. The credential exchange protocol (IPEX), from keripy. Watchers, jurors and judges | built, with tests in `tests/k8.rs`; in no release yet. Each protocol takes messages in and says what follows; nothing is sent, and what to send is given as data. Receipts spread round-robin; gossip is not built. A witness receipts a delegated event that lacks only its delegator's seal, since the delegator asks for the witnesses' signatures first |
| K9 | Backers. Registries with backers and registry rotation (`vcp` with backers, `vrt`, `bis`, `brv`), from keripy version 1 and the PTEL draft: the ACDC specification has neither. Ledger registrar backers for a key event log (`RB`, `NRB` and the registrar backer seal), from the KERI specification. **Built.** Registries: `tel` builds and reads `vcp` with backers, `vrt`, `bis`, `brv` and the four events that carry a digest in `vi`; the backers' signatures are held to the threshold of the management event in force, an event that lacks them waits, and the place of the anchoring event is checked where the message carries it. Key event logs: a registrar's anchoring on its ledger counts toward the backer threshold when the validator reports it (`Log::anchored_on_ledger`), and `registrar` holds the registrar's part, the seal that counts and the metadata in a `bar` message. The crate reads and writes no ledger: that is the caller's, or a sibling crate's | built |
| K10 | Key keeping: salt-derived key sequences and encryption at rest. **Built.** `keep` stretches an identifier's keys from a salt as keripy's key manager does (checked against keripy's keys), makes the keys of each inception and rotation, and holds every salt and seed as a cipher to one key pair, which a passcode can give. The operating system's randomness comes in through `getrandom`, behind the feature `entropy`. The crate still stores nothing: the keeper gives the form to store | built |

After K10 come the sibling crates: storage, transport, and runnable witness,
watcher, registrar and observer services.

## What the read changed

- **Version 2 moved forward.** It was the last format row. The
  specifications are written in version 2 only, and the messages of K7 and
  every item of K6 are defined on version 2 shapes. Building them on
  version 1 first would mean building them twice. Version 2 is now K4,
  before the log, the credentials and the messages are completed.
- **Fixes come first.** Six rules that the crate breaks or skips today are
  K1, ahead of any new feature.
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
  working code, not before.
- **New primitives come from vetted crates.** The other curves and hashes,
  CBOR, MessagePack, Argon2 and JSON Schema validation are not written here.
  Each heavy piece sits behind a feature that is on by default, so a plain
  dependency on the crate gets everything and a constrained build can turn
  off what it does not need. No KERI package is used.
- **Full means the three specifications.** `did:webs` and `did:keri`, the
  agent interface of KERIA and Signify, and the Trust Spanning Protocol stay
  out. They are separate specifications built on KERI.
