# Results: the specification's examples, the rules, resolving, and dependencies of openkeri-webs

What was checked in openkeri-webs, with the command for each result and what the check does not show. 25
December 2026. These are the checks of the project itself, and not an independent audit.

The crate follows the `did:webs` specification at its draft v0.10.3, commit `2d84ef2b` of 11 August 2026.
This version has two of four stages: the identifier, the derived document, the two transformations, the
designated aliases credential, the two published files, and resolving from their bytes. It fetches nothing,
and no exchange with another implementation was run.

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
| The streams of `keri.cesr` | They are printed with line breaks and indentation, so their bytes and digests cannot be checked. | Not used. |
| The designated aliases credential of "Designated Aliases event details" | Its rules section is left out, so its digest cannot be made again. With the rules section of the schema its size is `5f2` and not the `574` printed. | Not used. |

The reference implementation's repository has an example credential too
(`docker/scripts/example-acdc-and-data/desig-aliases-public.json`). Its rules section has the digest this
crate writes, and a credential made from its terms has its size and each of its fields. Its attribute
digest and its own digest are not those of its content. `cargo test -p openkeri-webs --test aliases
the_example` holds the crate to what of it computes, and shows that openkeri refuses the example as printed.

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
| 5 tests of the designated aliases credential: the schema by its digest, the rules section, the reader against the schema, issuance and revocation, a registry of another identifier | `cargo test -p openkeri-webs --test aliases` |
| 20 tests of publishing and resolving: see the next section | `cargo test -p openkeri-webs --test resolve` |
| The two examples of the guide | `cargo test -p openkeri-webs --doc` |
| The list of the specification's requirements, each with its status | [`conformance/did-webs.md`](../conformance/did-webs.md) |

### Limits

- The logs, registries and credentials in the tests are made by openkeri in memory. No stream made by
  keripy is read here.

## Publishing and resolving

**Result: the two files a controller publishes resolve to the derived document, and a file that breaks any
one step of the procedure gives no document.** Each failure is an error of DID Resolution.

| Step | What is refused in the tests |
|---|---|
| 1. The identifier | Texts that are no DID, DIDs of other methods, parameters that cannot be read, key formats that are not built |
| 2. Both files | A file that is missing, empty or blank |
| 3. The stream verifies | Bytes that are no stream, a stream cut short, a forged signature, an event with no signature, an event changed after signing, an event withheld, the log of another identifier, a message of another kind, a credential of another schema, a fork, a witnessed event with one receipt of the two it needs, a reply with a forged signature |
| 4. A designated alias | Nothing designated, one form without the other, another host, a port or a path that was not designated, a revoked designation, a designation that is not what its schema allows, a designation in a registry of another identifier |
| 6 and 7. `did.json` | Not JSON, not a `did:web` document, the document of another alias, a key replaced, a method, service, alias or field added or removed, the document from before a rotation, the stream from before a rotation |
| `versionId` | An event before the designation, an event past the end of the stream, a wrong document at each version |

More that the tests show:

- Without any one of its nine messages, the stream of an identifier with witnesses and an agent no longer
  proves its document. With the messages in the opposite order it still does.
- A delegated identifier resolves with its delegator's log in the stream and not without it.
- With a `versionId`, the document has the keys and the aliases of that event, and `nextVersionId`.
- Publishing twice gives the same bytes, and the stream reads back as the same messages.

### Limits

- A resolver given old files that belong together resolves them: the tests show it, and the guide lists it
  under what the method depends on.
- The delegator's URL is taken from `did.json` and held to its form. That the URL answers is not checked.
- The files in these tests come from this crate's own publisher. The exchange with the reference
  implementation is the next stage.

## Generated inputs

**Result: no generated text stopped the reader or the resolver, every identifier of the grammar was read
part for part, and no changed file resolved to another document.**

| What | Command |
|---|---|
| 256 cases for each of three properties: texts and near-identifiers, identifiers generated from the grammar, and weights against their common denominator | `cargo test -p openkeri-webs --test properties` |
| 48 cases of a derived document with one value replaced or removed in its published form | the same command |
| 256 cases of one byte replaced, added or removed, or the rest cut off, in `did.json` or in `keri.cesr`: the resolution fails, or gives the document of the unchanged files | the same command |
| 256 cases of generated bytes as the identifier and as the two files | the same command |
| The fuzz target `webs`: identifiers and documents as bytes | `cargo +nightly fuzz run webs` in `fuzz`, and `fuzz.yml` on each change |
| The fuzz target `webs_resolve`: the identifier and the two files after a published identifier. A document that resolves must be one the published files give | `cargo +nightly fuzz run webs_resolve`, and `fuzz.yml` on each change |

### Limits

- The changes are to the files of one identifier, one at a time. The fuzz target has no key of that
  identifier, so it shows that changed bytes do not resolve, and not that no forgery exists.
- openkeri has its own fuzz targets for the logs, the registries and the replies that a stream is made of.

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
- That an identifier resolves over the web. Nothing here fetches a file, follows a redirect or checks a
  certificate.
- That the draft stays as it is. A later revision of the specification can change a derived document.
