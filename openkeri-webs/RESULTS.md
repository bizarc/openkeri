# Results: the specification's examples, the rules, and dependencies of openkeri-webs

What was checked in openkeri-webs, with the command for each result and what the check does not show. 25
December 2026. These are the checks of the project itself, and not an independent audit.

The crate follows the `did:webs` specification at its draft v0.10.3, commit `2d84ef2b` of 11 August 2026.
This version has the first of four stages: the identifier, the derived document and its metadata, and the
two transformations. It does not resolve, and no exchange with another implementation was run.

## The examples of the specification

**Result: each example of the specification that can be computed is made again byte for byte, and five
are wrong as printed.** The tests take the keys, the threshold and the aliases of an example, derive the document or
the part of it, and compare the JSON text, with the order of its fields.

| What | Command |
|---|---|
| The sample identifiers and their two URLs | `cargo test -p openkeri-webs --test did the_sample_identifiers` |
| The Ed25519 method, the key of the full example, the `CesrKey` method, the two threshold examples and the designated aliases example | `cargo test -p openkeri-webs --test document of_the_specification` |
| The two transformation examples, each way | `cargo test -p openkeri-webs --test transform of_the_specification` |

### The examples that do not compute

Each was checked with a second program, apart from this crate (Python with the `cryptography` package for
Ed25519, and the curve equation for secp256k1).

| Example | What is wrong | What the tests do |
|---|---|---|
| The identifier `Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M`, in the threshold examples | It is not a valid CESR primitive: its second character has bits where the padding must be zero. | The test of the identifier refuses it. The threshold tests use the identifier of the other examples. |
| The two Ed25519 keys of the threshold examples | The `x` of each is not the key's bytes. | The tests compare the conditional proof byte for byte, and derive `x` from the key. |
| The secp256k1 key `1AAAAmbFVu-Wf8NCd63B9V0zsy7EgB_ocX2_n_Nh1FCmgF0Y` | It is not a point of the curve. | A test refuses it. |
| The secp256k1 key `1AAAAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk` | It is a point of the curve, and the `x` and `y` of the example are not its coordinates. | The `CesrKey` and threshold tests use the key as text. Coordinates are tested with other keys. |
| The streams of `keri.cesr` | They are printed with line breaks and indentation, so their bytes and digests cannot be checked. | Not used in this version. |

The two other Ed25519 examples are correct, and the tests hold the crate to them.

### Limits

- The specification has no example of a whole document for an identifier with witnesses, a mailbox, an
  agent or a delegator that can be computed from a log it gives. Those documents are held to the rules and
  to the structure of the examples, not to bytes of the specification.
- The specification marks its secp256r1 example as an illustration of structure, with a key that is not
  a key. It is not made again. The coordinates of both curves are held to the base points of their
  standards in openkeri's own test (`cargo test --test k3 an_ecdsa_key`).

## Each rule

**Result: each rule the crate holds an identifier, a document or a transformation to has a test that
breaks it alone and is refused.**

| What | Command |
|---|---|
| 12 tests of the identifier and its parameters: the method name, the host, the port, the path, the KERI identifier, `versionId`, `transformKeys` | `cargo test -p openkeri-webs --test did` |
| 25 tests of the document: keys of four algorithms, thresholds, relationships, witnesses, mailboxes, agents, a delegator, aliases, versions, deactivation | `cargo test -p openkeri-webs --test document` |
| 5 tests of the transformations | `cargo test -p openkeri-webs --test transform` |
| The example of the guide | `cargo test -p openkeri-webs --doc` |
| The list of the specification's requirements, each with its status | [`conformance/did-webs.md`](../conformance/did-webs.md) |

### Limits

- The designated aliases are a list the caller gives. No test here issues, reads or revokes the designated
  aliases credential, since this version does not have it.
- The logs in the tests are made by openkeri in memory. No log made by keripy is read here.

## Generated inputs

**Result: no generated text stopped the reader, every identifier of the grammar was read part for part,
and no published document changed in one place came back as the derived document.**

| What | Command |
|---|---|
| 256 cases for each of three properties: texts and near-identifiers, identifiers generated from the grammar, and weights against their common denominator | `cargo test -p openkeri-webs --test properties` |
| 48 cases of a derived document with one value replaced or removed in its published form | the same command |
| The fuzz target `webs`: identifiers and documents as bytes | `cargo +nightly fuzz run webs` in `fuzz`, and `fuzz.yml` on each change |

### Limits

- The fuzz target and the properties read an identifier and transform a document. They do not verify a
  log: openkeri has its own fuzz targets for that.
- A changed document is compared after the transformation. That comparison is the last step of resolving,
  and the steps before it are not built.

## Dependencies

**Result: the crate adds no dependency.** It uses openkeri and `serde_json`, which openkeri uses too. It
builds openkeri without its default features, with the three algorithms a document can have.

| Fact | Command |
|---|---|
| 79 crates of other people in a build on every platform | `cargo tree -p openkeri-webs -e normal,build --target all --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the last two on each change.

## What these results do not show

- That another implementation derives the same document. The reference implementation,
  `did-webs-resolver` 0.3.7, is behind this revision of the specification, and the exchange with it is a
  later stage.
- That a document resolves. Nothing here fetches a file or verifies a stream against a document.
- That the draft stays as it is. A later revision of the specification can change a derived document.
