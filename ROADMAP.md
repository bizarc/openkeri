# openkeri roadmap

The goal is a full implementation of KERI, CESR and ACDC. This file lists
the rows that take the crate there, in order. It lives with the crate so it
moves with the crate. A row is built one at a time, after a recommendation
is agreed; none is started yet.

## What "full" is measured against

- **The specifications.** The Trust over IP KERI, CESR and ACDC
  specifications, each at a dated revision named in row K0. Every
  requirement on a controller and on a validator maps to a test in a
  conformance table.
- **keripy's test vectors.** Release `v1.0.0` for the version 1 formats
  (already in `tests/vectors/`), and one later named release for the
  version 2 formats, chosen when row K8 opens. The vectors are text; keripy
  is not a dependency.

## Rows

| row | builds | status |
|---|---|---|
| K0 | Read the three specifications clause by clause; write the conformance table; correct the gap list below | open |
| K1 | CESR complete: the full code tables, the binary domain, a stream reader for mixed serializations, CBOR and MessagePack | open |
| K2 | Other algorithms for keys, signatures and digests | open |
| K3 | The key event log complete: every configuration trait, receipts from validators with rotating keys, first-seen ordering and replay, escrows, recovery of a delegated identifier by its delegator | open |
| K4 | Registries with backers, and registry rotation | open |
| K5 | ACDC complete: compact and partly disclosed forms, selective disclosure, edge operators, schema validation | open |
| K6 | Messages: query, reply and exchange, key state notices, endpoint and location records, introductions by URL (OOBI) as data | open |
| K7 | Witness agreement, multi-signature group coordination and the credential exchange protocol (IPEX), each as a state machine | open |
| K8 | The version 2 formats: events, CESR counters, the CESR-native serialization, credentials and registries | open |
| K9 | Key keeping: salt-derived key sequences and encryption at rest | open |

## The gaps

This list comes from knowledge of the specifications, not from the
clause-by-clause read. Row K0 corrects it.

**CESR**

- The full code tables: other key, digest and signature algorithms,
  variable-length codes, dates, text, salts and other number sizes.
- Signatures indexed separately in the current and the prior key lists.
- The full counter table, with large counts and the version 2 codes.
- The binary domain. Only the text domain is here.
- A stream reader that detects what comes next and reads JSON, CBOR and
  MessagePack in one stream.
- Signatures attached to a path inside a document.

**KERI**

- CBOR and MessagePack events.
- Every configuration trait, with establishment-only and do-not-delegate.
- Receipts from validators with rotating keys.
- First-seen ordering and replay.
- Escrows for an event that arrives out of order, partly signed, partly
  receipted, or waiting on its delegator.
- Recovery of a delegated identifier by its delegator.
- Query, reply and exchange messages, with the acceptance rules for a reply.
- Key state notices, and endpoint and location records.
- Introductions by URL (OOBI).
- The witness agreement protocol.
- Multi-signature group coordination.
- The rules for watchers and judges.
- Key creation and keeping.

**ACDC**

- Compact and partly disclosed forms, with a self-addressing identifier for
  each section.
- Selective disclosure and blinded attributes.
- Edge operators.
- Schema validation.
- The exchange protocol (IPEX).
- Registries with backers, and registry rotation.
- The version 2 credential and registry shapes.

## Open decisions

Each has a recommendation and waits for the owner.

- **Network and storage.** Recommended: the crate holds each protocol as a
  state machine that takes messages in and gives messages out, with storage
  behind a trait and an in-memory version included. Transport, a database
  and runnable witness and watcher services go in sibling crates beside
  this one.
- **Dependencies.** Recommended: the new curves and hashes, CBOR,
  MessagePack, Argon2 and a JSON Schema validator come from vetted crates,
  by the rule already applied to Ed25519 and Blake3. No KERI package is
  used.
- **The edge of "full".** Recommended: `did:webs` and `did:keri`, the agent
  interface of KERIA and Signify, and the Trust Spanning Protocol stay out.
  They are separate specifications built on KERI.
