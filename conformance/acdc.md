# ACDC conformance table

## What was read

| item | value |
|---|---|
| Title | Authentic Chained Data Containers (ACDC) |
| Publisher | Trust over IP, KERI Suite Working Group (the repository was renamed from `tswg-acdc-specification` to `kswg-acdc-specification`) |
| Revision string on the page | "Specification Status: v1.1"; DOI `https://doi.org/10.5281/zenodo.18792085` |
| Date | The page shows no date. HTTP `Last-Modified`: 28 August 2026 09:28 GMT. Head of `main` in the source repository: commit `f0bd097de318`, 28 August 2026 |
| URL read | `https://trustoverip.github.io/kswg-acdc-specification/` (the URL `https://trustoverip.github.io/tswg-acdc-specification/` returns 404) |
| Source checked against it | `https://raw.githubusercontent.com/trustoverip/kswg-acdc-specification/main/spec/spec-body.md`, fetched 6 December 2026. Its normative sentences were compared with the page. The source holds a few sentences the page does not; rows that rest on them say "source only" |
| Protocol version the document defines | ACDC 2.0 on CESR 2.0. Every current example carries a version string of the form `ACDCCAACAAJSON....`; one older example carries `ACDC10JSON......_` |
| Read in full | All body sections and the annex (performance, cryptographic strength, selective disclosure, bulk issuance, extensibility, protocol message types, working examples) |

### Separate documents

| document | referred to by the ACDC specification? | fetched? | note |
|---|---|---|---|
| IPEX, `draft-ssmith-ipex` (`https://github.com/trustoverip/tswg-ipex-specification`, last push 7 November 2023) | Not by name. The IPEX section says "a separate more detailed specification is being developed" and gives no link | Yes, `draft-ssmith-ipex.md` on `main` | It holds the same message table and the same issuer rule as the ACDC section, with signatures only (no seals). It adds no state machine, no field list for the messages and no error rules |
| PTEL, `draft-pfeairheller-ptel` (`https://github.com/WebOfTrust/ietf-ptel`, last push 31 July 2023) | No. The ACDC specification never mentions it, and never mentions backers, `vcp`, `vrt`, `iss`, `rev`, `bis` or `brv` | Yes, `draft-pfeairheller-ptel.md` on `main` | This draft, and keripy version 1, are the only source for registries with backers and for registry rotation. Its rows are in a table of their own below |

### Not read

- The CESR and KERI specifications, which this document cites for the version string format, the SAID protocol, the count codes (`-T`, `-a`, `-b`, `-F`, `-G`, `-I`, `-J`), the `exn` message and seals. Rows that depend on them say so; the sibling tables `cesr.md` and `keri.md` cover them.
- JSON Schema 2020-12, RFC 3339, the SPAC and TSP documents, and the informative references.
- The Zenodo record behind the DOI.
- No requirement in this table was filled in from memory. One row in the PTEL table is marked `unverified` because the draft states the idea without a rule.

### Columns

- `§` is the heading in the specification (it has no section numbers).
- `level`: MUST, SHOULD, MAY as the text states it; `definition` where the text defines a shape or a term without a keyword.
- `binds`: issuer, holder (the specification says Issuee, Discloser), verifier (Validator, Disclosee), or all.
- `evidence`: `KC` is `tests/keripy_credentials.rs`, `RU` is `tests/rules.rs`, `AP` is `tests/api.rs`.
- `row`: the roadmap row. `new` means no row covers it. `-` means nothing is owed.

## ACDC structure

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Introduction | Digests and signatures have about 128 bits of strength | MUST | all | done | `src/cesr.rs`, `src/keys.rs`: Blake3-256 and Ed25519 only | - |
| Ordered Nested Field Maps | Field maps are serialized in insertion order | MUST | all | done | `Cargo.toml` (`serde_json` with `preserve_order`); `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Top-Level Fields | The top-level fields are `v, t, d, u, i, rd, s, a, A, e, r` | definition | all | partial | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: a version 2 credential holds `v, t, d, u, i, rd, s, a, e, r`. `A` is carried as its digest and not computed | K6 |
| Field Ordering | Fields that are present appear in that order | MUST | all | partial | `acdc::credential` writes them in order; `Credential::parse` does not refuse another order | K6 |
| Required Fields | `v`, `d`, `i` and `s` are present | MUST | all | done | `Credential::parse` in `src/acdc.rs` refuses a credential without any of them | - |
| Other Reserved Fields | The labels `d, u, i, rd, dt, n, o, w, l` are reserved at every level | MUST | all | partial | `d, u, i, dt, n` are used with the stated meaning; `rd, o, w, l` are not read; only `d` is kept out of caller attributes | K6 |
| Compact Labels | Normative labels are one or two characters | MUST | all | done | `src/acdc.rs` | - |
| Version String Field | `v` is the first field of a JSON, CBOR or MessagePack ACDC | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`: `Credential::parse` holds the fields to their order, `v` first | - |
| Version String Field | The protocol in the version string is `ACDC` | MUST | all | done | `Credential::parse` refuses another protocol (`src/acdc.rs`, `said::parse_version`) | - |
| Version String Field | The version string states the ACDC version and the CESR genus version (the version 2 format, `ACDCMmmGggKKKKSSSS.`) | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form` | - |
| Version String Field | A stream parser uses the version string to find and read each message body; bodies in one stream may differ in serialization | SHOULD | verifier | missing | No stream reader | K2 |
| Legacy Version String Field Format | An implementation of version 2 also reads the version 1 version string | MUST | verifier | done | `said::parse_version`; `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Message Type Field | An ACDC without `t` is of type `acm` | definition | all | partial | `Credential::parse` reads a version 2 credential without `t` as `acm`; the crate always writes `t`, and no test reads one without it | K6 |
| Message Type Field | `t` is present in every other message type and in every CESR-native message (the text is inconsistent on `acm` in JSON, CBOR and MessagePack: one sentence says optional, the next says required) | MUST | all | partial | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: `acm`, `act` and `acg` state `t`, natively too. The section and registry message types are not built | K6 |
| SAID Fields | `d` is the SAID of the enclosing map, by the SAID protocol | MUST | all | done | `src/said.rs`; `KC::a_credential_with_a_changed_attribute_is_refused` | - |
| SAID Fields | The value of `s`, `a`, `e`, `r` is a field map or the SAID of that map | MUST | all | partial | `parse` takes text or a map for `a, e, r` and text only for `s`; a compact section cannot be expanded or checked against a block given later | K6 |
| Registry SAID Field | `rd` is the SAID of the registry's inception event; it may sit at the top level or inside `a` or `A` | definition | all | partial | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`; `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: read and written at the top level. Inside `a` or `A` it is not read | K6 |
| UUID Fields | A `u` field may appear in any block and blinds that block's SAID | MAY | issuer | partial | `Terms.nonce` writes one value at the top level and in `a` (`KC::a_private_credential_with_a_recipient_matches_byte_for_byte`); no other block; entropy not checked | K6 |
| AID Fields | `i` is an identifier whose key state KERI establishes | MUST | all | done | `src/verify.rs` reports a problem when the issuer's log is not held; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Datetime, dt Fields | `dt` is an RFC 3339 date and time with microseconds and a UTC offset (source only: the offset is numeric, never `Z`) | MUST | issuer | partial | The caller's text is written as given; neither `credential` nor `parse` checks the format | K6 |
| Partially Disclosable Attribute Section Field | `a` may hold nested maps, each expanded or given by its SAID | MAY | issuer | missing | Nested blocks get no SAID and are not compacted | K6 |
| Selectively Disclosable Aggregate Section Field | An ACDC does not have both a non-empty `a` and a non-empty `A` | MUST | all | missing | `A` is unknown to the crate; a credential with both parses | K6 |

## ACDC variants

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| ACDC Variants | Every variant has a compact form, where each section is its SAID, and expanded forms | definition | all | missing | No function compacts or expands a credential | K6 |
| Most compact form SAID | Each block that has a `d` has exactly one SAID, computed depth first with every nested block that has a `d` replaced by its SAID | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`: the specification's accreditation credential, expanded and most compact | - |
| Most compact form SAID | A leaf block's SAID is computed on its fully expanded form | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form` (`acdc::compact`, to any depth) | - |
| Most compact form SAID | The compact form is the first entry in the `oneOf` list for its field | MUST | issuer | missing | No schema handling | K6 |
| Most compact form SAID | An edge names another ACDC by its most compact form SAID | definition | all | partial | A version 2 credential's `d` is that digest (`k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`), and an edge is matched by it; no test chains version 2 credentials | K6 |
| Compact ACDC | With an aggregate section, the compact form holds the aggregate identifier as the value of `A` | definition | all | missing | No `A` | K6 |
| Public ACDC | An ACDC without a top-level `u` is treated as public | SHOULD | all | done | `Terms.nonce: None` in `src/acdc.rs`; `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Private ACDC | A top-level `u` with enough entropy makes the ACDC private | MAY | issuer | partial | `u` is written (`KC::a_private_credential_with_a_recipient_matches_byte_for_byte`); with no compact form nothing is hidden in practice | K6 |
| Metadata ACDC | An empty top-level `u` marks a metadata ACDC; its `a` or `A` may be empty or absent | definition | all | missing | Not built and not recognized; `credential` always writes `a` | K6 |
| Metadata ACDC | A metadata ACDC is presented with the discloser's commitments only, never the issuer's | definition | holder | missing | No presentation | K8 |

## Schema section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Type-is-schema | An ACDC has no type field; `s` is its type | definition | all | done | `src/acdc.rs` | - |
| Type-is-schema | Schemas are JSON Schema 2020-12, used by the ACDC profile | MUST | all | missing | No schema is ever held or run | K6 |
| Schema ID Field Label | The top-level `$id` of a schema is its bare SAID, and the ACDC's `s` equals it | MUST | all | partial | `api` operation `said` computes a SAID under any label (`AP::a_map_gets_its_own_digest_under_the_label_asked_for`); nothing checks a schema against `s` | K6 |
| Schema ID Field Label | A bundled subschema's `$id` includes its SAID and the subschema verifies against it | MUST | all | missing | No schema handling | K6 |
| Static (Immutable) Schema | A schema is self-contained and fixed; dynamic references and non-local `$id` or `$ref` without a SAID are not used | MUST | all | missing | No schema handling | K6 |
| Static (Immutable) Schema | A `$ref` may use a bare SAID, a `sad:` URI or an OOBI URL | MAY | all | missing | No schema handling; OOBI is in K6 | K6 |
| Static (Immutable) Schema | A `$ref` may use a `did:` URL (`did:webs`, `did:keri`) | MAY | all | out of scope | Excluded by the roadmap's "Decided" section | - |
| Schema dialect | `$schema`, when present, is `https://json-schema.org/draft/2020-12/schema`; it is an identifier and is never fetched | MUST | all | missing | No schema handling | K6 |
| Schema dialect | The validator controls the validation code; a mismatch with `$schema` fails validation | SHOULD | verifier | missing | No schema handling | K6 |
| Schema Versioning | A schema has a top-level `version` in `major.minor.patch` form; a new `$id` has a new `version`; a backward-incompatible schema has a higher major number | MUST | issuer | missing | No schema handling | K6 |
| Schema Availability | An ACDC is verifiable when its schema is available; caches are available enough for the use | SHOULD | issuer | missing | No schema store | K6 |
| Composable JSON Schema | `a`, `e` and `r` are described by `oneOf` with a compact and an expanded variant, and the ACDC validates against an allowed combination | MUST | all | missing | No schema validation | K6 |
| Composable JSON Schema | The schema itself verifies against its SAID and against one of its `oneOf` variants | MUST | verifier | missing | No schema validation | K6 |
| Composable JSON Schema | The validator checks the schema SAID it expects, and validates against the schema with the compact variant removed after full disclosure | SHOULD | verifier | missing | `Credential::schema` returns the SAID; nothing compares or validates | K6 |

## Attribute section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Reserved field labels | `d, u, i, rd, dt` are reserved at every level of `a` | definition | all | partial | `d, u, i, dt` written by `acdc::credential`; `rd` is not known | K6 |
| Cargo, cargo field | `cargo` at the top of `a` holds opaque data, serializable in the ACDC's serialization | MUST | issuer | partial | Passed through like any attribute; no test | K6 |
| Compact Attribute Section Schema | A compact `a` is a text SAID | definition | all | partial | `parse` accepts text for `a`; `attributes()` then returns nothing and no expansion exists | K6 |
| Targeted Attribute Section | The recipient is named by `i` at the top of `a`, and is an identifier | MUST | issuer | partial | `Terms.recipient` (`KC::a_private_credential_with_a_recipient_matches_byte_for_byte`); not checked to be an identifier, and `verify` does not read it | K6 |
| Untargeted Attribute Section | An ACDC without `i` in `a` has no recipient | definition | all | done | `Terms.recipient: None` in `src/acdc.rs`; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Attribute Section Variants | `u` at the top of `a` makes the attributes private; without it they are public even in compact form | MUST | all | partial | `u` is written; nothing classifies a credential, and no compact form exists | K6 |
| Targeted private-attribute section example | An expanded `a` disclosed later is verified against the SAID in the compact form | SHOULD | verifier | partial | The SAID of an expanded `a` is checked on parse (`block_holds`); a block supplied beside a compact `a` cannot be checked | K6 |
| Nested Partially Disclosable Attribute Section Example | A nested block with `d` and `u` can be given by its SAID | MAY | holder | missing | No nested blocks | K6 |

## Aggregate section and selective disclosure

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Aggregate Section | `A` is an aggregate identifier, or a list whose first entry is that identifier and whose other entries are blinded attribute blocks or their SAIDs | definition | all | missing | No `A` | K6 |
| Selectively disclosable Aggregate of attribute blocks | Each block has its own `d` and `u`, and all its fields are disclosed together | MUST | holder | missing | No `A` | K6 |
| Computation of the AGID | The aggregate identifier is the digest of the list of block SAIDs, serialized in the ACDC's own serialization with the first entry filled with `#` | definition | all | missing | No `A` | K6 |
| Inclusion proof via aggregated list digest | The holder gives the disclosed block, the full list, the compact ACDC and the issuance seal | definition | holder | missing | No `A` | K6 |
| Inclusion proof via aggregated list digest | The verifier computes the block SAID, finds it in the list, computes the aggregate, matches it to `A`, computes the most compact SAID and finds the seal in the issuer's log, directly or through a registry | definition | verifier | missing | No `A` | K6 |
| Composed Schema for selectively disclosable Aggregate section | The schema uses `oneOf` for compact or expanded and `anyOf` over the blocks | definition | issuer | missing | No schema handling | K6 |
| CESR Native Serialization | The aggregate is computed over the CESR-native list when the ACDC is CESR-native | definition | all | missing | No CESR-native form | K6 |
| Annex, Selective Disclosure | Every implementation supports an ACDC that uses this minimal selective disclosure | MUST | all | missing | No `A` | K6 |
| Annex, Inclusion proof via Merkle tree root digest | The aggregate may instead be a Merkle root (the body says this is beyond this version) | MAY | all | missing | Not built | new |
| Annex, Hierarchical derivation | The `u` values may be derived from a shared salt with paths `0`, `0/0`, `0/1` | MAY | issuer | missing | No salt derivation | K10 |

## Edge section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Edge Section | `e` is an optional top-level block, the top edge group | MAY | issuer | done | `Terms.edges`; `RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked` | - |
| Edge Section | The edge section can be given by its SAID alone | MUST | all | missing | A compact `e` parses, but `edges()` is then empty and verification passes without following any edge | K6 |
| Edge-group, SAID | A `d` in an edge group is first and is the SAID of the block | MUST | all | partial | The SAID of the top `e` block is checked (`block_holds`); its position is not; nested groups are not checked | K6 |
| Edge-group | Reserved fields appear in the order `d, u, o, w`; a group has no `n` | MUST | issuer | missing | Not checked | K6 |
| Block Types | Edge groups nest, each under a locally unique label that is not reserved | MUST | issuer | missing | Not read; a nested group is now reported as a problem (`k1.rs an_edge_the_crate_cannot_read_is_reported`) | K6 |
| Edge-group, Operator | A group's `o` is `AND`, `OR`, `NAND`, `NOR`, `AVG` or `WAVG`; without `o` it is `AND` | MUST | verifier | partial | Every top-level edge must verify, which is `AND` (`src/verify.rs`); `o` is never read | K6 |
| Edge-group, Weight | `w` follows `d, u, o`; the top group has no `w` | MUST | issuer | missing | Not read | K6 |
| Labeled nested edge and edge-group fields | Labeled entries follow all reserved fields, and no block has a type field | MUST | issuer | missing | Not checked | K6 |
| Edge | An edge is a block with `n`; its reserved fields appear in the order `d, u, n, s, o, w` | MUST | issuer | partial | An entry with `n` is read as an edge (`Credential::edges`); order is not checked | K6 |
| Edge, SAID | An edge's `d` is first and is the SAID of the edge block | MUST | all | missing | An edge's own `d` is not checked | K6 |
| Compact edge | An edge with `d` can be given by its SAID, public or private | MAY | holder | missing | Not read; a text entry is now reported as a problem (`k1.rs an_edge_the_crate_cannot_read_is_reported`) | K6 |
| Edge, UUID | An edge's `u` follows `d` and has about 128 bits of entropy | MUST | issuer | missing | Not read | K6 |
| Edge, Node | `n` is the SAID of the ACDC the edge points to; without `d` it is the first field | MUST | issuer | partial | `n` is read (`RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked`); position not checked | K6 |
| Edge, Node | The verifier confirms that the SAID of the ACDC supplied for an edge equals `n` | MUST | verifier | done | `k1.rs a_credential_handed_over_for_an_edge_must_be_the_one_the_edge_names` | - |
| Edge, Node | The verifier confirms that the ACDC an edge points to satisfies its own schema | MUST | verifier | missing | No schema validation | K6 |
| Edge, Schema | With `s` on an edge, the ACDC it points to also validates against that schema; two validations when the SAIDs differ | MUST | verifier | partial | `src/verify.rs` compares the two schema SAIDs and reports a difference as a problem; a different but compatible schema fails | K6 |
| Edge, Operator | An edge's `o` is one unary operator or a list of them; the later of two that conflict wins | definition | verifier | missing | Not read | K6 |
| Edge, Operator | Without `I2I`, `NI2I` or `DI2I`, the effective operator is `I2I` when the far ACDC has a recipient and `NI2I` when it has none | MUST | verifier | done | `k1.rs a_credential_chained_to_one_issued_to_someone_else_does_not_verify`, `a_credential_issued_to_no_one_may_be_chained_from_by_anyone` | - |
| Edge, Operator | `I2I`: the issuer of this ACDC is the recipient of the far ACDC | MUST | verifier | done | `k1.rs a_credential_chained_to_one_issued_to_someone_else_does_not_verify` | - |
| Edge, Operator | `DI2I`: the issuer is the far recipient or an identifier it delegated | MUST | verifier | partial | `verify::issuer_rule` walks the delegators in the log; `k1.rs a_credential_chained_to_one_issued_to_someone_else_does_not_verify` covers the recipient itself and an identifier it did not delegate, and no test covers a delegate | K6 |
| Edge, Operator | `NI2I` lifts the requirement; `NOT` inverts the validity of the far ACDC | definition | verifier | partial | `NI2I` is applied (`k1.rs a_credential_chained_to_one_issued_to_someone_else_does_not_verify`); `NOT` is reported as an operator the crate does not apply | K6 |
| Edge, Weight | An edge's `w` follows the other reserved fields | MUST | issuer | missing | Not read | K6 |
| Simple compact edge | An edge with only `n` may be written as the far SAID alone | MAY | issuer | missing | Not read; a text entry, and `e` written as a list as in keripy's version 1.0.0 vector, are now reported as problems (`k1.rs an_edge_the_crate_cannot_read_is_reported`) | K6 |
| Edge-group, Operator | An ACDC whose edge points to an invalid ACDC is invalid, by the default chain logic | MAY | verifier | done | `RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked`; `AP::a_revocation_fails_the_credential_and_the_one_that_hangs_from_it` | - |
| Edge, Node | Edges and ACDCs form a directed graph without cycles | definition | all | partial | `src/verify.rs` stops at depth 16, which ends a cycle; a cycle is not named as such | K6 |

## Rule section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Rule Section | `r` is a top-level block of legal language with its own SAID | definition | issuer | partial | `Terms.rules` and `block` in `src/acdc.rs`; `parse` checks the SAID when `d` is present; no test | K6 |
| Rule Section | The rule section can be given by its SAID alone | MUST | all | partial | A text `r` parses; no expansion or check against a block given later | K6 |
| Rule-group | A rule group's reserved fields are `d, u, l` in that order; labeled rules and groups follow them; no type field | MUST | issuer | missing | Not checked | K6 |
| Rule | A rule has `l`, may have `d` and `u`, has no other field, in the order `d, u, l` | MUST | issuer | missing | Not checked | K6 |
| Rule, SAID | A `d` in a rule or rule group is first and is the SAID of its block | MUST | all | missing | Only the top `r` block's SAID is checked | K6 |
| Rule, UUID | A `u` in a rule or rule group follows `d` and has about 128 bits of entropy | MUST | issuer | missing | Not read | K6 |
| Compact Rule | A rule with `d` can be given by its SAID; the schema says so with `oneOf` | MAY | holder | missing | No compaction | K6 |
| Simple Compact Rule | A rule with only `l` may be written as the legal text alone | MAY | issuer | partial | Carried as data; not read as a rule | K6 |
| Rule Discovery | A rule section or rule can be found by its SAID through an OOBI, or attached at issuance | MAY | issuer | missing | No discovery | K7 |

## Disclosure and protection from exploitation

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Binding to Key State | The issuer anchors a seal for the ACDC's state in its key event log, directly or through a registry (the text says "must" in lower case) | MUST | issuer | partial | Through a version 1 registry: `src/tel.rs`, `RU::a_credential_verifies_when_issued_and_fails_when_revoked`. Direct anchoring of the ACDC's SAID with no registry is not read: `verify` reports "names no registry" | K6 |
| Binding to Key State | The registry inception's SAID and every update event are anchored in the issuer's log | MUST | issuer | partial | Done for `vcp`, `iss`, `rev` (`Registries::process`; `AP::after_a_rotation_an_issuance_signed_by_the_old_key_is_refused`); not for `rip`, `upd`, `bup` | K6 |
| Binding to Key State | The verifier finds the seal in the issuer's log and ties the state to the keys at that event | definition | verifier | done | `src/tel.rs` (`anchor`), `Report.keys_at_issuance` in `src/verify.rs`; `RU::a_credential_of_an_issuer_whose_log_forks_does_not_verify` | - |
| TEL Registrars and TEL Observers | A registrar publishes a registry for the issuer; an observer caches it for verifiers so that checking state does not reach the issuer | definition | all | missing | Services, which the roadmap puts in sibling crates; no row names them | new |
| Graduated Disclosure | The mechanisms are compact, metadata, partial, nested partial, full, selective and bulk-issued instance disclosure | definition | holder | partial | Full disclosure only | K6 |
| Graduated Disclosure | A block disclosed in compact form has a schema with `oneOf` for its compact and full forms | MUST | issuer | missing | No schema handling | K6 |
| Contractually Protected Disclosure | Under chain-link confidentiality, each discloser applies the original terms of use to the next recipient | MUST | holder | missing | No exchange | K8 |
| Contractually Protected Disclosure | A contingent disclosure is made by the responsible party when its condition is met | MUST | holder | missing | No exchange | K8 |
| Three-party Exploitation Model | Encryption of a disclosure to its recipient is left to SPAC and the Trust Spanning Protocol | definition | all | out of scope | Excluded by the roadmap's "Decided" section | - |

## Issuance and Presentation Exchange (IPEX)

The section says it is non-normative, and normative only "in the sense that it specifies the message types and routes that SHOULD be used".

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| IPEX Protocol Messages | The messages are KERI exchange (`exn`) messages; the route is the value of the `r` field | MUST | all | missing | No `exn` message | K7 |
| IPEX Protocol Messages | `apply`, from the disclosee: schema or its SAID, attribute and aggregate label lists, a signature; may start an exchange | SHOULD | verifier | missing | No IPEX | K8 |
| IPEX Protocol Messages | `offer`, from the discloser: metadata ACDC or its SAID, schema, partial disclosure, a signature; may start an exchange | SHOULD | holder | missing | No IPEX | K8 |
| IPEX Protocol Messages | `agree`, from the disclosee: a signature or anchored seal on the offer or its SAID; never starts an exchange | SHOULD | verifier | missing | No IPEX | K8 |
| IPEX Protocol Messages | `grant`, from the discloser: the full or selectively disclosed ACDC, a signature; may start an exchange | SHOULD | holder | missing | No IPEX | K8 |
| IPEX Protocol Messages | `admit`, from the disclosee: a signature or anchored seal on the grant or its SAID; never starts an exchange | SHOULD | verifier | missing | No IPEX | K8 |
| IPEX Protocol Messages | `spurn`, from either side, rejects an `apply`, an `offer` or an `agree`; never starts an exchange | SHOULD | all | missing | No IPEX | K8 |
| IPEX Protocol Messages | The order is apply, offer, agree, grant, admit, each answering the one before | definition | all | missing | No IPEX; the specification gives the order as a table only, with no states, timeouts or error rules | K8 |
| Commitments via SAID | A commitment to a SAID is checked by first verifying the SAID against its data, then the signature or seal | MUST | verifier | partial | SAIDs and anchors are verified (`src/said.rs`, `src/tel.rs`); no signature or seal on a variant is handled | K8 |
| Commitments via SAID | Discloser and disclosee each sign or seal the variant exchanged; the discloser gives proof of issuance and proof of disclosure | SHOULD | all | missing | No IPEX | K8 |
| Issuer Commitment Rules | The issuer signs or seals the SAID of the most compact form | MUST | issuer | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: the registry event the issuer's log anchors names the digest of the most compact form | - |
| Issuer Commitment Rules | The issuer also signs or seals other variants | SHOULD | issuer | missing | One form only | K6 |
| Issuer Commitment Rules | Proof of disclosure expands the most compact form block by block, each block verified against its SAID | MAY | verifier | partial | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`: a credential with any of its blocks expanded is verified block by block against the one digest. There is no call that takes a compact credential and a block disclosed later | K6 |
| Disclosure-specific (Bespoke) Issued ACDCs | A discloser may issue its own ACDC with an edge to the one it discloses | MAY | holder | partial | An ACDC with an edge can be issued (`RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked`); references into the far ACDC by JSON Pointer or SAD path are not read | K6 |

## Registries (transaction event logs)

The specification defines one registry: `rip`, `upd` and `bup` events with ACDC version 2 version strings. The crate has keripy version 1's `vcp`, `iss` and `rev`, which this specification does not contain. A row is `partial` where the crate enforces the same rule on the version 1 shape.

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Overview | A transaction event is anchored in a key event log by a seal whose JSON form is `{"s", "d"}`; the CESR form is a couple under count code `-T` | MUST | issuer | partial | `Kel::anchor_of` in `src/kel.rs` matches a seal `{"i", "s", "d"}`, keripy version 1's form; the `{"s", "d"}` form and `-T` are not read | K6 |
| Validating transaction events | A registry has a unique identifier and belongs to the identifier whose log seals its events | definition | all | partial | `vcp` identifier is its own SAID and names its issuer in `ii` (`src/tel.rs`); `verify` reports "The registry belongs to another issuer" | K6 |
| Validating transaction events | Registry events carry no signature; the seal in the signed log stands for one | definition | all | done | `src/tel.rs`; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Validating transaction events | The verifier confirms the state by finding the seal in the issuer's log | definition | verifier | done | `Registries::process` refuses an event the log does not anchor; `AP::after_a_rotation_an_issuance_signed_by_the_old_key_is_refused` | - |
| Registry Message Types and Fields | The event types are `rip` (inception), `upd` (update) and `bup` (blindable update) | definition | all | missing | `Registries::process` reads `vcp`, `iss`, `rev` only | K6 |
| Registry Inception event fields | `rip` has exactly `v, t, d, u, i, n, dt` in that order, with `n` equal to 0 | MUST | issuer | missing | No `rip` | K6 |
| Update event fields | `upd` has exactly `v, t, d, rd, n, p, dt, td, ts` in that order (the field list writes `ta`; the descriptions and examples write `td`) | MUST | issuer | missing | No `upd` | K6 |
| Blindable Update event fields | `bup` has exactly `v, t, d, rd, n, p, dt, b` in that order | MUST | issuer | missing | No `bup` | K6 |
| Version String, v field | A registry event's version string names the protocol `ACDC` | MUST | issuer | missing | The crate's registry events carry `KERI10JSON` | K6 |
| SAID, d field | `d` is the SAID of the event | MUST | all | done | `finish` in `src/tel.rs`; `KC::registry_events_match_byte_for_byte` | - |
| UUID, u field | `u` in `rip` is a nonce with about 128 bits of entropy | MUST | issuer | partial | `vcp` carries a caller-supplied nonce in `n` (`tel::registry_incept`); its entropy is not checked | K6 |
| Issuer, i field | `i` in `rip` is the issuer; a seal in another identifier's log is an endorsement, not issuance | MUST | all | partial | `process` looks for the anchor only in the log of the identifier in `ii` (`src/tel.rs`) | K6 |
| Registry SAID, rd field | `rd` in every update is the SAID of the `rip` event, and an ACDC's `rd`, when given, has the same value | MUST | all | partial | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: a version 2 credential's `rd` is matched to a held registry. The registry is keripy's `vcp`, not the specification's `rip` | K6 |
| Sequence number, n field | `n` is lowercase hex without leading zeros, starts at 0 and rises by one across the registry | MUST | issuer | partial | `said::hex` enforces the form on version 1's `s`; the count there is per credential (0 for `iss`, 1 for `rev`), not across the registry | K6 |
| Prior event SAID, p field | `p` is the SAID of the event before it in the registry | MUST | issuer | partial | A `rev` must name its `iss` (`src/tel.rs`; `KC::registry_events_match_byte_for_byte` for the bytes) | K6 |
| Datetime, dt field | `dt` is an RFC 3339 date and time with microseconds and UTC offset, by the issuer's clock | MUST | issuer | partial | Written as the caller gives it; not checked | K6 |
| Transaction ACDC SAID, td field | `td` is the top-level `d` of the ACDC | definition | issuer | partial | Version 1 puts the credential's SAID in `i` of `iss` and `rev` (`src/tel.rs`) | K6 |
| Transaction state, ts field | `ts` is one of a small set of text values, such as `issued` and `revoked` | MUST | issuer | partial | State comes from the event type; `tel::Status` gives issued, revoked, not issued (`RU::a_credential_verifies_when_issued_and_fails_when_revoked`) | K6 |
| Blinded attribute, b field | `b` is the SAID of the blinded attribute block | MUST | issuer | missing | No `bup` | K6 |
| Blinded Attribute Block | The block is `d, u, td, ts` as CESR primitives joined in that order, with no labels | MUST | all | missing | Not built | K6 |
| Blinded Attribute Block | A disclosed block is attached under count code `-a` or `--a`; one group may hold several | MUST | holder | missing | The codes are not in `src/cesr.rs` | K6 |
| Calculating the SAID of the serialized Blinded Attribute block | The block's SAID is the digest of the joined text with the first slot filled with `#` | MUST | all | missing | Not built | K6 |
| Blinded Attribute Block | An empty `td`, `ts` or `u` is the CESR empty primitive `1AAP`; `ts` uses a CESR tag or text code | MUST | all | missing | The codes are not in `src/cesr.rs` | K2 |
| Blinded Attribute Block, UUID | `u` has about 128 bits of entropy; a `u` derived from a shared salt and the sequence number keeps that strength | MUST | issuer | missing | No salt derivation | K10 |
| Blinded State Disclosure | Each new event raises the sequence number, and so the blind, whether or not the state changes | MUST | issuer | missing | No `bup` | K6 |
| Blinded State Disclosure | The discloser finds the state by trying each possible `td` and `ts` against the published `b` | definition | holder | missing | No `bup` | K6 |
| Registry Message Types and Fields | One registry may mix `upd` and `bup` events | MAY | issuer | missing | Neither exists | K6 |
| Bound Blinded Attribute Block | The bound block is `d, u, td, ts, bn, bd`, attached under `-b` or `--b` | MUST | all | missing | Not built | K6 |
| Bound Issuee Key Event fields | `bn` and `bd` are the sequence number and SAID of the recipient's latest key event when the update is published; placeholders are 0 and `1AAP` | MUST | issuer | missing | Not built | K6 |

## Annex: bulk issuance

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Basic Bulk Issuance Procedure | The issuer anchors a seal for the set, directly or through a registry whose update names the aggregate `B` in `td` | MUST | issuer | missing | Not built | new |
| Basic Bulk Issuance Procedure | `B` is the digest of the joined blinded digests, each the digest of a blinding nonce joined to one ACDC's SAID | definition | all | missing | Not built | new |
| Basic Bulk Issuance Procedure | Source only: joins are over CESR text; one digest algorithm for the whole set; path indices are lowercase hex without leading zeros; the blinding nonce is derived at path `k.` | MUST | issuer | missing | Not built; needs the salt derivation of K9 | new |
| Basic Bulk Issuance Procedure | A bulk registry uses `bup`, and the holder does not disclose the registry SAID before the terms are agreed | SHOULD | all | missing | Not built | new |
| Basic Bulk Issuance Procedure | The verifier computes the ACDC's SAID and its blinded digest, finds it in the list, computes `B` and finds the seal | definition | verifier | missing | Not built | new |
| Independent Registry Bulk-Issued ACDCs | Each copy with its own recipient identifier gets its own registry, and each registry event is anchored | MUST | issuer | missing | Not built | new |
| Independent Registry Transaction Event Seals Using Merkle Tree Roots | One seal may be the root of a Merkle tree over many registry events | MAY | issuer | missing | Not built | new |

## Annex: message types and serialization

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Ordered Nested Field Maps | JSON is a serialization of an ACDC | definition | all | done | `src/said.rs`, `src/acdc.rs`; `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Ordered Nested Field Maps | CBOR and MessagePack are serializations of an ACDC | definition | all | missing | JSON only | K2 |
| Message Type Table | The message types are `acm`, `act`, `acg`, the section types `sch`, `att`, `agg`, `edg`, `rul`, and the registry types | definition | all | partial | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: `acm`, `act` and `acg`. The section types and the registry types are not built | K6 |
| ACDC of type acm in CESR native format | A CESR-native `acm` is a field map under `-G` or `--G`, fields in the top-level order, `v, d, i, s` required | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry` | - |
| ACDC of type act in CESR native format | An `act` is fixed fields under `-F` or `--F`: `v, t, d, u, i, rd, s, a, e, r`, all present, empty where unused | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry` (`Credential::fixed`) | - |
| ACDC of type acg in CESR native format | An `acg` is fixed fields with `A` in place of `a` | MUST | all | partial | Read and written with the aggregate as its digest (`native::acdc_fixed_fields`); no test, and an aggregate given as a list is not written | K6 |
| ACDC as a top-level set of fixed fields | Empty values are the empty text primitive, the empty map group or the empty list group (the text gives both `1AAK` and `4BAA` for an empty primitive) | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: empty text is `1AAP` and an empty section is the empty map group, as keripy writes them | - |
| ACDC as a top-level field map | The CESR-native version field gives protocol and versions, not serialization or size | definition | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry` | - |
| Section Message top-level fields | A section message has `v, t, d`, then its one section field; every field is present | MUST | all | missing | No section messages | K6 |
| Section Message top-level fields | The section's own SAID equals the section value in the ACDC's most compact form | MUST | verifier | missing | No section messages | K6 |

## Totals

Rows in the tables above, which follow the ACDC specification:

| status | rows |
|---|---|
| done | 32 |
| partial | 48 |
| missing | 93 |
| out of scope | 2 |
| all | 167 |

## Registry rules that are not in the ACDC specification

These come from `draft-pfeairheller-ptel` (read) and from keripy version 1. The ACDC specification does not cite either. They are not counted in the totals.

| § (PTEL draft) | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Configuration | A registry inception `vcp` with `NB` in `c` has no backers, and its credentials use `iss` and `rev` | definition | issuer | done | `tel::registry_incept`, `Registries::process`; `KC::registry_events_match_byte_for_byte` | - |
| Simple Credential Issuance, Revocation | `iss` at sequence number 0, then `rev` at 1 naming the issuance as prior | definition | issuer | done | `src/tel.rs`; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Transaction Event Log | A registry event carries an attachment naming the key event that anchors it, as a sequence number and digest couple | definition | issuer | partial | The couple is read and written (`src/event.rs` `seal_source`; `KC::a_seal_source_couple_matches`); `Registries::process` finds the anchor by search and does not use it | K9 |
| Registry Inception Event | A `vcp` without `NB` lists backers in `b` (keripy adds the threshold `bt`) | definition | issuer | missing | `process` refuses any `vcp` that is not backerless | K9 |
| Registry Rotation Event | `vrt` adds backers with `ba` and removes them with `br`, chained by `p` | definition | issuer | missing | `process` refuses `vrt` | K9 |
| Credential Issuance, Revocation Event | `bis` and `brv` name the management event in force in `ra` (`i, s, d`) | definition | issuer | missing | `process` refuses `bis` and `brv` | K9 |
| Verifiable Credential TELs | `iis`, `irv`, `ibs`, `ibr` carry the credential's digest in `vi` when its identifier is not its SAID | definition | issuer | missing | Not read | K9 |
| Self-Addressing Identifiers in a TEL | Backers sign each credential event, indexed into the backer list at that point (the draft states this in one sentence and gives no rule for thresholds or receipts) | `unverified` | verifier | missing | Not built | K9 |

## What the roadmap missed or misordered

**Which version the crate's credential matches.** The crate's credential and registry match keripy version 1 practice only. They do not match the specification's current version, which is ACDC 2.0, and the specification defines no version 1 shape to match: it requires a version 2 implementation to read the version 1 version string and says nothing else about version 1. The differences, each checked in the source:

- The version string is `ACDC10JSON......_`; the specification's is `ACDCCAACAAJSON....` with the CESR genus version.
- The registry reference is `ri` and names a `vcp` event; the specification's is `rd` and names a `rip` event.
- The top-level `d` is computed over the expanded credential. The specification computes it over the most compact form, so the SAID of the same credential differs, and so does every edge that names it.
- There is no `t` and no `A`.
- Registry events are `vcp`, `iss`, `rev` with `KERI10JSON` version strings and a seal of `{i, s, d}`. The specification's are `rip`, `upd`, `bup` with ACDC version strings and a seal of `{s, d}`.

**What that means for row K8.** K8 is listed last, as a change of format. For ACDC it is the specification itself. Every K5 item (compact forms, the most compact SAID, sections given by SAID, selective disclosure) is defined on the version 2 shape, and so is the only registry the specification has. Building K5 on the version 1 shape first produces SAIDs and registry events that K8 then replaces. The credential and registry part of K8 should come before K5, or be built with it, and the version 1 shape kept as a second reader for keripy's vectors.

**Row K4 has no basis in the ACDC specification.** The specification has no backers, no registry rotation and none of `vcp`, `vrt`, `bis`, `brv`. They exist in keripy version 1 and in the PTEL draft of 2023, which the specification does not cite. K4 is conformance to keripy version 1, not to the specification. The registry the specification does require, with blindable state (`bup`, the blinded and bound attribute blocks, count codes `-a` and `-b`), is in no row by name; this table assigns it to K8.

**Requirements no row covers.**

- Bulk issuance (annex): the aggregate `B`, the blinded inclusion proof, and one registry per copy. Seven rows marked `new`. It depends on salt-derived nonces, which the roadmap puts in K9 for keys only.
- Salt derivation is needed before K9 for three ACDC features: the blind of a `bup` event, the `u` values of a selectively disclosable ACDC, and bulk issuance. K9 names key sequences and encryption at rest, not nonces.
- Registrars and observers. The specification describes them as the way a verifier checks state without reaching the issuer. They are services, so they belong in a sibling crate, but no row names them.
- Issuance with no registry, where the issuer's log anchors the ACDC's SAID directly. Today `verify` reports such a credential as not issued. Assigned to K5.
- The CESR codes the registry needs (`1AAP`, the tag and text codes for `ts`, count codes `-T`, `-a`, `-b`, `-F`, `-G`, `-I`, `-J`) must be in K1's code tables before the registry part of K8.

**Gaps in what was built at version 0.1.1.** These were verification holes, not future features. The first row of fixes closed them as stated under each:

- A recipient is never checked on an edge. The specification's default (`I2I`) requires that the issuer of a credential be the recipient of the credential its edge points to. `verify` did not compare them, so a credential chained to one issued to another party verified. Fixed: `I2I`, `NI2I` and `DI2I` are applied, with the specification's default when an edge states none; any other operator is reported.
- An edge the crate cannot read is skipped without a problem reported: a compact `e`, a compact or simple compact edge (text in place of a block), and an edge inside a nested group. keripy's own version 1.0.0 vector writes `e` as a list of simple compact edges, so that credential verified without its source being followed. Fixed: each is reported as a problem. Reading them remains missing.
- `verify::credential` trusts the caller's `resolve` to return the credential an edge names. Only the `api` resolver matched by SAID. Fixed: a credential whose SAID is not the one the edge names is refused.

**IPEX.** The ACDC section is non-normative and the separate draft adds nothing to it: neither defines message fields, states, timeouts or errors. K7 calls for IPEX "as a state machine"; the state machine will have to be taken from keripy's behavior and named as such, not from a specification. The `exn` message it rides on (K6) must exist first, which the roadmap already orders correctly. Witness agreement and multi-signature coordination, grouped with IPEX in K7, are not in the ACDC specification.

**Inconsistencies in the specification** that a build will have to decide and record: whether `t` is required for `acm` in JSON; the transaction target label, `ta` in the field table and `td` everywhere else; the sequence number label of `rip`, `n` in the field list and `s` in the sentence after it; the empty primitive, `1AAK` in one annex paragraph and `4BAA` in the next and `1AAP` in the registry section; and the page lagging its own source on bulk issuance and the date format.
