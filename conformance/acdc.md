# ACDC conformance table

## What was read

| item | value |
|---|---|
| Title | Authentic Chained Data Containers (ACDC) |
| Publisher | Trust over IP, KERI Suite Working Group (the repository was renamed from `tswg-acdc-specification` to `kswg-acdc-specification`) |
| Revision string on the page | "Specification Status: v1.1"; DOI `https://doi.org/10.5281/zenodo.18792085` |
| Date | The page shows no date. HTTP `Last-Modified`: 28 August 2026 09:28 GMT. Head of `main` in the source repository: commit `f0bd097de318`, 28 August 2026 |
| URL read | `https://trustoverip.github.io/kswg-acdc-specification/` (the URL `https://trustoverip.github.io/tswg-acdc-specification/` returns 404) |
| Source checked against it | `https://raw.githubusercontent.com/trustoverip/kswg-acdc-specification/main/spec/spec-body.md`, fetched 6 December 2026. Its normative sentences were compared with the page. The source holds a few sentences the page does not; rows that rest on them are marked "source only" |
| Protocol version the document defines | ACDC 2.0 on CESR 2.0. Every current example has a version string of the form `ACDCCAACAAJSON....`; one older example has `ACDC10JSON......_` |
| Read in full | All body sections and the annex (performance, cryptographic strength, selective disclosure, bulk issuance, extensibility, protocol message types, working examples) |

### Separate documents

| document | referred to by the ACDC specification? | fetched? | note |
|---|---|---|---|
| IPEX, `draft-ssmith-ipex` (`https://github.com/trustoverip/tswg-ipex-specification`, last push 7 November 2023) | Not by name. The IPEX section says "a separate more detailed specification is being developed" and gives no link | Yes, `draft-ssmith-ipex.md` on `main` | It holds the same message table and the same issuer rule as the ACDC section, with signatures only (no seals). It adds no state machine, no field list for the messages and no error rules |
| PTEL, `draft-pfeairheller-ptel` (`https://github.com/WebOfTrust/ietf-ptel`, last push 31 July 2023) | No. The ACDC specification never mentions it, and never mentions backers, `vcp`, `vrt`, `iss`, `rev`, `bis` or `brv` | Yes, `draft-pfeairheller-ptel.md` on `main` | This draft, and keripy version 1, are the only source for registries with backers and for registry rotation. Its rows are in a table of their own below |

### Not read

- The CESR and KERI specifications, which this document cites for the version string format, the SAID protocol, the count codes (`-T`, `-a`, `-b`, `-F`, `-G`, `-I`, `-J`), the `exn` message and seals. Rows that depend on them are marked; the sibling tables `cesr.md` and `keri.md` cover them.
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
| Top-Level Fields | The top-level fields are `v, t, d, u, i, rd, s, a, A, e, r` | definition | all | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`; `k6.rs the_aggregate_identifier_matches_the_specification`: every field, with `A` as its identifier or as a list | - |
| Field Ordering | Fields that are present appear in that order | MUST | all | done | `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: `Credential::parse` refuses top-level fields out of their order | - |
| Required Fields | `v`, `d`, `i` and `s` are present | MUST | all | done | `Credential::parse` in `src/acdc.rs` refuses a credential without any of them | - |
| Other Reserved Fields | The labels `d, u, i, rd, dt, n, o, w, l` are reserved at every level | MUST | all | done | `k15.rs reserved_labels_among_attributes_keep_their_meaning`: in a version 2 credential `i`, `dt` and `rd` are held to their meaning in every block of the attribute and aggregate sections, an attribute named `n`, `o`, `w` or `l` is refused at every level, when written and when read, and `u`, `i` and `dt` at the top of the attributes come from their own fields of `Terms`. `d` and `u` were already held to their place (`k6.rs`). A version 1 credential takes `i` where the caller puts it, as keripy writes it | K15 |
| Compact Labels | Normative labels are one or two characters | MUST | all | done | `src/acdc.rs` | - |
| Version String Field | `v` is the first field of a JSON, CBOR or MessagePack ACDC | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`: `Credential::parse` holds the fields to their order, `v` first | - |
| Version String Field | The protocol in the version string is `ACDC` | MUST | all | done | `Credential::parse` refuses another protocol (`src/acdc.rs`, `said::parse_version`) | - |
| Version String Field | The version string states the ACDC version and the CESR genus version (the version 2 format, `ACDCMmmGggKKKKSSSS.`) | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form` | - |
| Version String Field | A stream parser uses the version string to find and read each message body; bodies in one stream may differ in serialization | SHOULD | verifier | done | `k15.rs signed_credentials_stream_in_line_with_other_messages`: `acdc::read_stream` finds each credential by its version string, or by its count code where it is CESR-native, in a stream that mixes JSON, CBOR, MessagePack and CESR-native bodies with key events | K15 |
| Legacy Version String Field Format | An implementation of version 2 also reads the version 1 version string | MUST | verifier | done | `said::parse_version`; `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Message Type Field | An ACDC without `t` is of type `acm` | definition | all | done | `k15.rs a_credential_without_a_message_type_is_read_as_acm`: a version 2 credential with no `t` is read, and `Credential::message_type` gives `acm`. The crate writes `t` | K15 |
| Message Type Field | `t` is present in every other message type and in every CESR-native message (the text is inconsistent on `acm` in JSON, CBOR and MessagePack: one sentence says optional, the next says required) | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: `acm`, `act` and `acg` state `t`, natively too; `k6.rs a_section_travels_as_a_message_of_its_own`: the section messages `sch`, `att`, `agg`, `edg` and `rul`; `k6.rs the_specifications_registry_events_read_and_are_made_again`: the registry messages | K15 |
| SAID Fields | `d` is the SAID of the enclosing map, by the SAID protocol | MUST | all | done | `src/said.rs`; `KC::a_credential_with_a_changed_attribute_is_refused` | - |
| SAID Fields | The value of `s`, `a`, `e`, `r` is a field map or the SAID of that map | MUST | all | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`; `k6.rs a_credential_validates_against_its_schema_in_every_form`: each of `s, a, e, r` is a block or its digest; `Credential::expand` puts a block back and checks it against the digest | - |
| Registry SAID Field | `rd` is the SAID of the registry's inception event; it may sit at the top level or inside `a` or `A` | definition | all | done | Read at the top level, inside `a` and inside a block of `A` (`Credential::registry`); `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open` covers the top level and `a`, and `k15.rs the_registry_is_named_inside_a_block_of_the_aggregate_section` covers `A`, in each serialization | K15 |
| UUID Fields | A `u` field may appear in any block and blinds that block's SAID | MAY | issuer | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`; `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`; `k6.rs rules_are_a_tree_of_clauses`; `k6.rs the_aggregate_identifier_matches_the_specification`; `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: a `u` in any block, held to a nonce of 128 bits or more (`salt::is_nonce`) | - |
| AID Fields | `i` is an identifier whose key state KERI establishes | MUST | all | done | `src/verify.rs` reports a problem when the issuer's log is not held; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Datetime, dt Fields | `dt` is an RFC 3339 date and time with microseconds and a UTC offset (source only: the offset is numeric, never `Z`) | MUST | issuer | done | `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: `cesr::datetime` holds `dt` to the form when a credential is made and when it is read | - |
| Partially Disclosable Attribute Section Field | `a` may hold nested maps, each expanded or given by its SAID | MAY | issuer | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`: a nested block with `d` is compacted and expanded like a section | - |
| Selectively Disclosable Aggregate Section Field | An ACDC does not have both a non-empty `a` and a non-empty `A` | MUST | all | done | `k6.rs the_aggregate_identifier_matches_the_specification`: `structure` in `src/acdc.rs` refuses a credential with both | - |

## ACDC variants

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| ACDC Variants | Every variant has a compact form, where each section is its SAID, and expanded forms | definition | all | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`: `Credential::disclose` and `Credential::expand`, against the examples of the specification | - |
| Most compact form SAID | Each block that has a `d` has exactly one SAID, computed depth first with every nested block that has a `d` replaced by its SAID | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form`: the specification's accreditation credential, expanded and most compact | - |
| Most compact form SAID | A leaf block's SAID is computed on its fully expanded form | MUST | all | done | `k4.rs a_version_2_credential_has_the_digest_of_its_most_compact_form` (`acdc::compact`, to any depth) | - |
| Most compact form SAID | The compact form is the first entry in the `oneOf` list for its field | MUST | issuer | done | `k15.rs an_issuer_publishes_a_schema_with_a_version_and_the_compact_variant_first`: `schema::issue` and `schema::check_issued` refuse a schema whose compact variant is not first in a `oneOf`. A verifier reads a `oneOf` in any order (`k6.rs a_credential_validates_against_its_schema_in_every_form`) | K15 |
| Most compact form SAID | An edge names another ACDC by its most compact form SAID | definition | all | done | `k6.rs a_chain_verifies_with_registries_schemas_and_groups_together`; `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds`: version 2 credentials chained by that digest | - |
| Compact ACDC | With an aggregate section, the compact form holds the aggregate identifier as the value of `A` | definition | all | done | `k6.rs the_aggregate_identifier_matches_the_specification` | - |
| Public ACDC | An ACDC without a top-level `u` is treated as public | SHOULD | all | done | `Terms.nonce: None` in `src/acdc.rs`; `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Private ACDC | A top-level `u` with enough entropy makes the ACDC private | MAY | issuer | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`; `k6.rs a_metadata_credential_commits_without_the_digest_of_the_real_one`: `Credential::is_private`; the compact form hides what the nonce blinds | - |
| Metadata ACDC | An empty top-level `u` marks a metadata ACDC; its `a` or `A` may be empty or absent | definition | all | done | `k6.rs a_metadata_credential_commits_without_the_digest_of_the_real_one`: `Credential::metadata` and `is_metadata` | - |
| Metadata ACDC | A metadata ACDC is presented with the discloser's commitments only, never the issuer's | definition | holder | done | `Ipex::accept` refuses an offer of a metadata credential that embeds the issuer's events or has another's signature on the credential (`k8.rs an_exchange_holds_each_message_to_its_place`) | - |

## Schema section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Type-is-schema | An ACDC has no type field; `s` is its type | definition | all | done | `src/acdc.rs` | - |
| Type-is-schema | Schemas are JSON Schema 2020-12, used by the ACDC profile | MUST | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `src/schema.rs`, run by the `jsonschema` crate, as 2020-12 unless the schema states draft-07 | - |
| Schema ID Field Label | The top-level `$id` of a schema is its bare SAID, and the ACDC's `s` equals it | MUST | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `schema::saidify`, `schema::said`; `verify::credential_with` refuses a schema whose digest is not the credential's `s` | - |
| Schema ID Field Label | A bundled subschema's `$id` includes its SAID and the subschema verifies against it | MUST | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `schema::check` holds a bundled schema to the digest in its `$id` | - |
| Static (Immutable) Schema | A schema is self-contained and fixed; dynamic references and non-local `$id` or `$ref` without a SAID are not used | MUST | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `schema::check` refuses dynamic references and a reference that leaves the schema without a digest | - |
| Static (Immutable) Schema | A `$ref` may use a bare SAID, a `sad:` URI or an OOBI URL | MAY | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form` for a bare digest and a `sad:` URI; `k7.rs an_introduction_is_data_until_it_is_proven` for an OOBI URL. Each names a schema the verifier holds, checked by its digest; the crate fetches nothing | - |
| Static (Immutable) Schema | A `$ref` may use a `did:` URL (`did:webs`, `did:keri`) | MAY | all | out of scope | Excluded by the roadmap's "Decided" section | - |
| Schema dialect | `$schema`, when present, is `https://json-schema.org/draft/2020-12/schema`; it is an identifier and is never fetched | MUST | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `schema::check_issued` holds a schema to be published to 2020-12, and nothing is fetched. A verifier also reads JSON Schema draft-07, which every published vLEI schema states: `k6.rs a_draft_07_schema_is_read_as_draft_07_and_not_published` | - |
| Schema dialect | The validator controls the validation code; a mismatch with `$schema` fails validation | SHOULD | verifier | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: the validator is built for the dialect the schema states, one of the two this crate validates (2020-12 and draft-07), or for 2020-12 where it states none, and `check` fails a schema that names any other | - |
| Schema Versioning | A schema has a top-level `version` in `major.minor.patch` form; a new `$id` has a new `version`; a backward-incompatible schema has a higher major number | MUST | issuer | done | `k15.rs an_issuer_publishes_a_schema_with_a_version_and_the_compact_variant_first`: `schema::issue` refuses a schema with no `version` or one that is not `major.minor.patch`, and `schema::follows` holds a new schema to the rule (`k6.rs a_credential_validates_against_its_schema_in_every_form`). A verifier reads a schema with no `version`, as the examples of the specification have none | K15 |
| Schema Availability | An ACDC is verifiable when its schema is available; caches are available enough for the use | SHOULD | issuer | done | The verifier gives the schemas it holds (`verify::Held.schemas`); a schema that is not held is reported and the credential is not passed as validated (`k6.rs a_chain_verifies_with_registries_schemas_and_groups_together`) | - |
| Composable JSON Schema | `a`, `e` and `r` are described by `oneOf` with a compact and an expanded variant, and the ACDC validates against an allowed combination | MUST | all | done | `k6.rs a_credential_validates_against_its_schema_in_every_form` | - |
| Composable JSON Schema | The schema itself verifies against its SAID and against one of its `oneOf` variants | MUST | verifier | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `schema::said` and `schema::validate` | - |
| Composable JSON Schema | The validator checks the schema SAID it expects, and validates against the schema with the compact variant removed after full disclosure | SHOULD | verifier | done | `k6.rs a_credential_validates_against_its_schema_in_every_form`: `schema::validate_full` removes the compact variants; `verify::credential_with` checks the digest it was given | - |

## Attribute section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Reserved field labels | `d, u, i, rd, dt` are reserved at every level of `a` | definition | all | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`; `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: `rd` inside `a` is read as the registry | - |
| Cargo, cargo field | `cargo` at the top of `a` holds opaque data, serializable in the ACDC's serialization | MUST | issuer | done | `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: carried as it is, and not looked into | - |
| Compact Attribute Section Schema | A compact `a` is a text SAID | definition | all | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`: a compact `a` is expanded with `Credential::expand` | - |
| Targeted Attribute Section | The recipient is named by `i` at the top of `a`, and is an identifier | MUST | issuer | done | `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: `structure` refuses a recipient that is not one whole primitive; `Credential::recipient` reads it, and `verify` applies it to edges | - |
| Untargeted Attribute Section | An ACDC without `i` in `a` has no recipient | definition | all | done | `Terms.recipient: None` in `src/acdc.rs`; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Attribute Section Variants | `u` at the top of `a` makes the attributes private; without it they are public even in compact form | MUST | all | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`: `Credential::has_private_attributes`; `keripy_credentials.rs a_private_credential_holds_a_nonce_of_its_own_in_its_attributes`: `Terms::attribute_nonce` in `a`, in version 1 as in version 2 | - |
| Targeted private-attribute section example | An expanded `a` disclosed later is verified against the SAID in the compact form | SHOULD | verifier | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`: `Credential::expand` refuses a block whose digest is not the one in the compact form | - |
| Nested Partially Disclosable Attribute Section Example | A nested block with `d` and `u` can be given by its SAID | MAY | holder | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block` | - |

## Aggregate section and selective disclosure

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Aggregate Section | `A` is an aggregate identifier, or a list whose first entry is that identifier and whose other entries are blinded attribute blocks or their SAIDs | definition | all | done | `k6.rs the_aggregate_identifier_matches_the_specification` | - |
| Selectively disclosable Aggregate of attribute blocks | Each block has its own `d` and `u`, and all its fields are disclosed together | MUST | holder | done | `k6.rs the_aggregate_identifier_matches_the_specification`: `Credential::disclose` gives a block whole or as its digest | - |
| Computation of the AGID | The aggregate identifier is the digest of the list of block SAIDs, serialized in the ACDC's own serialization with the first entry filled with `#` | definition | all | done | `k6.rs the_aggregate_identifier_matches_the_specification`: `acdc::aggregate_id`, against the JSON and the CESR-native examples of the specification | - |
| Inclusion proof via aggregated list digest | The holder gives the disclosed block, the full list, the compact ACDC and the issuance seal | definition | holder | done | `k6.rs the_aggregate_identifier_matches_the_specification`; `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: the selectively disclosed credential holds the block and the full list; the seal is found in the issuer's log | - |
| Inclusion proof via aggregated list digest | The verifier computes the block SAID, finds it in the list, computes the aggregate, matches it to `A`, computes the most compact SAID and finds the seal in the issuer's log, directly or through a registry | definition | verifier | done | `k6.rs the_aggregate_identifier_matches_the_specification`; `k6.rs a_chain_verifies_with_registries_schemas_and_groups_together`: `Credential::parse` computes each step; `verify::credential_with` finds the seal, directly or through a registry | - |
| Composed Schema for selectively disclosable Aggregate section | The schema uses `oneOf` for compact or expanded and `anyOf` over the blocks | definition | issuer | done | `k6.rs the_aggregate_identifier_matches_the_specification`: a schema with `oneOf` and `anyOf` over the blocks validates the full, compact and selectively disclosed forms | - |
| CESR Native Serialization | The aggregate is computed over the CESR-native list when the ACDC is CESR-native | definition | all | done | `k6.rs the_aggregate_identifier_matches_the_specification` | - |
| Annex, Selective Disclosure | Every implementation supports an ACDC that uses this minimal selective disclosure | MUST | all | done | `k6.rs the_aggregate_identifier_matches_the_specification` | - |
| Annex, Inclusion proof via Merkle tree root digest | The aggregate may instead be a Merkle root (the body says this is beyond this version) | MAY | all | done | `Terms::aggregate_tree` makes the section's identifier the root of the tree in `src/merkle.rs` over its blocks' digests; `Credential::block_proof` and `Credential::holds_block` show one block under it. `merkle.rs an_aggregate_section_under_a_root_discloses_one_block_with_a_proof`. For a bulk-issued set: `bulk::Set::root`, `bulk::verify_in_tree`; `merkle.rs a_bulk_issued_set_under_a_root_is_proved_without_the_other_copies`. The specification names no construction: the tree is this crate's choice | - |
| Annex, Hierarchical derivation | The `u` values may be derived from a shared salt with paths `0`, `0/0`, `0/1` | MAY | issuer | done | `k6.rs a_salt_stretches_to_the_keys_of_the_specification`; `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`: `src/salt.rs`. The specification names the paths and not the function; the crate uses keripy's Argon2id | - |

## Edge section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Edge Section | `e` is an optional top-level block, the top edge group | MAY | issuer | done | `Terms.edges`; `RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked` | - |
| Edge Section | The edge section can be given by its SAID alone | MUST | all | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`; `k6.rs a_chain_verifies_with_registries_schemas_and_groups_together`: a compact `e` is expanded with `Credential::expand`; `verify` reports edges it was not shown (`Credential::unread_edges`) | - |
| Edge-group, SAID | A `d` in an edge group is first and is the SAID of the block | MUST | all | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`: checked in every group | - |
| Edge-group | Reserved fields appear in the order `d, u, o, w`; a group has no `n` | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Block Types | Edge groups nest, each under a locally unique label that is not reserved | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`; `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds` | - |
| Edge-group, Operator | A group's `o` is `AND`, `OR`, `NAND`, `NOR`, `AVG` or `WAVG`; without `o` it is `AND` | MUST | verifier | done | `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds`: `AND`, `OR`, `NAND`, `NOR` decide validity. `k15.rs a_group_averages_a_property_of_the_credentials_its_edges_point_to`: `EdgeGroup::average_of` reads one property of each far credential, named by a JSON Pointer or a SAD path, and gives the mean for `AVG` and the mean weighted by `w` for `WAVG`, through nested groups. The schema or the governance framework says which property; the caller passes its reference | K15 |
| Edge-group, Weight | `w` follows `d, u, o`; the top group has no `w` | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Labeled nested edge and edge-group fields | Labeled entries follow all reserved fields, and no block has a type field | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Edge | An edge is a block with `n`; its reserved fields appear in the order `d, u, n, s, o, w` | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Edge, SAID | An edge's `d` is first and is the SAID of the edge block | MUST | all | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Compact edge | An edge with `d` can be given by its SAID, public or private | MAY | holder | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`; `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds`: a member written as one digest is read as an edge to a held credential with that digest, and otherwise reported | - |
| Edge, UUID | An edge's `u` follows `d` and has about 128 bits of entropy | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`; `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: `salt::is_nonce` on every `u` | - |
| Edge, Node | `n` is the SAID of the ACDC the edge points to; without `d` it is the first field | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Edge, Node | The verifier confirms that the SAID of the ACDC supplied for an edge equals `n` | MUST | verifier | done | `k1.rs a_credential_handed_over_for_an_edge_must_be_the_one_the_edge_names` | - |
| Edge, Node | The verifier confirms that the ACDC an edge points to satisfies its own schema | MUST | verifier | done | `k6.rs a_chain_verifies_with_registries_schemas_and_groups_together`: each credential in a chain is validated against its own schema when the verifier holds schemas | - |
| Edge, Schema | With `s` on an edge, the ACDC it points to also validates against that schema; two validations when the SAIDs differ | MUST | verifier | done | `k6.rs a_chain_verifies_with_registries_schemas_and_groups_together`: `verify` runs the second validation when the digests differ | - |
| Edge, Operator | An edge's `o` is one unary operator or a list of them; the later of two that conflict wins | definition | verifier | done | `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds`: one operator or a list; the last of the issuer rules wins | - |
| Edge, Operator | Without `I2I`, `NI2I` or `DI2I`, the effective operator is `I2I` when the far ACDC has a recipient and `NI2I` when it has none | MUST | verifier | done | `k1.rs a_credential_chained_to_one_issued_to_someone_else_does_not_verify`, `a_credential_issued_to_no_one_may_be_chained_from_by_anyone` | - |
| Edge, Operator | `I2I`: the issuer of this ACDC is the recipient of the far ACDC | MUST | verifier | done | `k1.rs a_credential_chained_to_one_issued_to_someone_else_does_not_verify` | - |
| Edge, Operator | `DI2I`: the issuer is the far recipient or an identifier it delegated | MUST | verifier | done | `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds`: a delegate of the far recipient passes `DI2I` and fails `I2I` | - |
| Edge, Operator | `NI2I` lifts the requirement; `NOT` inverts the validity of the far ACDC | definition | verifier | done | `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds`: `NOT` inverts | - |
| Edge, Weight | An edge's `w` follows the other reserved fields | MUST | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges` | - |
| Simple compact edge | An edge with only `n` may be written as the far SAID alone | MAY | issuer | done | `k6.rs the_edge_section_is_a_tree_of_groups_and_edges`; `k6.rs edge_groups_and_operators_decide_whether_a_chain_holds` | - |
| Edge-group, Operator | An ACDC whose edge points to an invalid ACDC is invalid, by the default chain logic | MAY | verifier | done | `RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked`; `AP::a_revocation_fails_the_credential_and_the_one_that_hangs_from_it` | - |
| Edge, Node | Edges and ACDCs form a directed graph without cycles | definition | all | done | `k6.rs a_chain_that_leads_back_to_itself_is_reported`: `verify` names the cycle | - |

## Rule section

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Rule Section | `r` is a top-level block of legal language with its own SAID | definition | issuer | done | `k6.rs rules_are_a_tree_of_clauses` | - |
| Rule Section | The rule section can be given by its SAID alone | MUST | all | done | `k6.rs rules_are_a_tree_of_clauses`; `k6.rs the_specifications_credentials_compact_and_expand_block_by_block` | - |
| Rule-group | A rule group's reserved fields are `d, u, l` in that order; labeled rules and groups follow them; no type field | MUST | issuer | done | `k6.rs rules_are_a_tree_of_clauses` | - |
| Rule | A rule has `l`, may have `d` and `u`, has no other field, in the order `d, u, l` | MUST | issuer | done | `k6.rs rules_are_a_tree_of_clauses` | - |
| Rule, SAID | A `d` in a rule or rule group is first and is the SAID of its block | MUST | all | done | `k6.rs rules_are_a_tree_of_clauses` | - |
| Rule, UUID | A `u` in a rule or rule group follows `d` and has about 128 bits of entropy | MUST | issuer | done | `k6.rs rules_are_a_tree_of_clauses`; `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`: `salt::is_nonce` on every `u` | - |
| Compact Rule | A rule with `d` can be given by its SAID; the schema allows this with `oneOf` | MAY | holder | done | `k6.rs rules_are_a_tree_of_clauses` | - |
| Simple Compact Rule | A rule with only `l` may be written as the legal text alone | MAY | issuer | done | `k6.rs rules_are_a_tree_of_clauses`: `Credential::rules` reads it as a rule | - |
| Rule Discovery | A rule section or rule can be found by its SAID through an OOBI, or attached at issuance | MAY | issuer | done | `k7.rs an_introduction_is_data_until_it_is_proven`: `endpoint::fetched` checks a rule block fetched by its digest; attaching at issuance is `acdc` | - |

## Disclosure and protection from exploitation

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Binding to Key State | The issuer anchors a seal for the ACDC's state in its key event log, directly or through a registry (the text says "must" in lower case) | MUST | issuer | done | `k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`; `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: a seal of the digest in the issuer's log, or a registry | - |
| Binding to Key State | The registry inception's SAID and every update event are anchored in the issuer's log | MUST | issuer | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`; `k6.rs the_specifications_registry_events_read_and_are_made_again`: `registry::Registries::process` takes no `rip`, `upd` or `bup` without its seal in the issuer's log | - |
| Binding to Key State | The verifier finds the seal in the issuer's log and ties the state to the keys at that event | definition | verifier | done | `src/tel.rs` (`anchor`), `Report.keys_at_issuance` in `src/verify.rs`; `RU::a_credential_of_an_issuer_whose_log_forks_does_not_verify` | - |
| TEL Registrars and TEL Observers | A registrar publishes a registry for the issuer; an observer caches it for verifiers so that checking state does not reach the issuer | definition | all | done | `k14.rs registries::a_registrar_publishes_a_registry_and_an_observer_keeps_a_copy_for_verifiers` and `the_specifications_registry_travels_as_a_stream_of_its_events`: `observer::Observer` and `http::observer`. As services over sockets: `openkeri-serve/tests/serve.rs an_observer_keeps_a_copy_of_the_registries_a_registrar_publishes`. An event anchored under a Merkle root is served with its proof beside the stream, and an observer takes it in under the proof: `k18.rs a_proof_travels_beside_a_registry_and_its_events_are_taken_in_under_it`, and over sockets `an_observer_follows_a_registry_whose_events_are_anchored_under_merkle_roots` | K14, K18 |
| Graduated Disclosure | The mechanisms are compact, metadata, partial, nested partial, full, selective and bulk-issued instance disclosure | definition | holder | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block`; `k6.rs a_metadata_credential_commits_without_the_digest_of_the_real_one`; `k6.rs the_aggregate_identifier_matches_the_specification`; `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies` | - |
| Graduated Disclosure | A block disclosed in compact form has a schema with `oneOf` for its compact and full forms | MUST | issuer | done | `k6.rs a_credential_validates_against_its_schema_in_every_form` | - |
| Contractually Protected Disclosure | Under chain-link confidentiality, each discloser applies the original terms of use to the next recipient | MUST | holder | done | `ipex::carries_terms` checks that a form disclosed onward holds the rule section received; a metadata form made from a credential keeps it, and `Ipex::accept` refuses a grant whose rules are not those offered (`k8.rs an_exchange_runs_apply_offer_agree_grant_admit`, `an_exchange_holds_each_message_to_its_place`) | - |
| Contractually Protected Disclosure | A contingent disclosure is made by the responsible party when its condition is met | MUST | holder | done | `Ipex::oblige`, `condition_met` and `outstanding`: a contingent disclosure is owed from the moment its condition is met until the responsible party's grant of what the rule committed to is accepted (`k8.rs commitments_and_contingent_disclosure_are_checked`). Whether the condition is met is the application's to say | - |
| Three-party Exploitation Model | Encryption of a disclosure to its recipient is left to SPAC and the Trust Spanning Protocol | definition | all | out of scope | Excluded by the roadmap's "Decided" section | - |

## Issuance and Presentation Exchange (IPEX)

The section states that it is non-normative, and normative only "in the sense that it specifies the message types and routes that SHOULD be used".

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| IPEX Protocol Messages | The messages are KERI exchange (`exn`) messages; the route is the value of the `r` field | MUST | all | done | `k7.rs an_exchange_transaction_is_a_chain_between_two_parties`: exchange messages at `/ipex/` routes. The protocol itself is K8 | - |
| IPEX Protocol Messages | `apply`, from the disclosee: schema or its SAID, attribute and aggregate label lists, a signature; may start an exchange | SHOULD | verifier | done | `ipex::apply`, keripy's payload `m`, `s`, `a`, `i`; signed by its sender and checked by `Ipex::accept` (`k8.rs an_exchange_runs_apply_offer_agree_grant_admit`) | - |
| IPEX Protocol Messages | `offer`, from the discloser: metadata ACDC or its SAID, schema, partial disclosure, a signature; may start an exchange | SHOULD | holder | done | `ipex::offer`: the credential, often its metadata form, embedded as keripy embeds it (same test) | - |
| IPEX Protocol Messages | `agree`, from the disclosee: a signature or anchored seal on the offer or its SAID; never starts an exchange | SHOULD | verifier | done | `ipex::agree`: the disclosee's signature on a message that holds the offer's digest; it never starts (same test, and `an_exchange_holds_each_message_to_its_place`) | - |
| IPEX Protocol Messages | `grant`, from the discloser: the full or selectively disclosed ACDC, a signature; may start an exchange | SHOULD | holder | done | `ipex::grant`, with the events that prove issuance where given; `Ipex::verify` checks the credential against the issuer's log and registry (same tests) | - |
| IPEX Protocol Messages | `admit`, from the disclosee: a signature or anchored seal on the grant or its SAID; never starts an exchange | SHOULD | verifier | done | `ipex::admit` (same tests) | - |
| IPEX Protocol Messages | `spurn`, from either side, rejects an `apply`, an `offer` or an `agree`; never starts an exchange | SHOULD | all | done | `ipex::spurn` answers an apply, an offer or an agree, and a grant as keripy allows; nothing answers a spurn (`k8.rs an_exchange_holds_each_message_to_its_place`) | - |
| IPEX Protocol Messages | The order is apply, offer, agree, grant, admit, each answering the one before | definition | all | done | `ipex::Step::answers` and `Ipex::accept`: each message answers the one before, once, from the party it was sent to. The states are keripy's, since the specification gives the order as a table only (`k8.rs an_exchange_holds_each_message_to_its_place`, `version_2_opens_an_exchange_with_an_exchange_inception`) | - |
| Commitments via SAID | A commitment to a SAID is checked by first verifying the SAID against its data, then the signature or seal | MUST | verifier | done | `ipex::committed` and `committed_credential`: the digest is verified against the data, then the signature or the seal on the digest (`k8.rs commitments_and_contingent_disclosure_are_checked`) | - |
| Commitments via SAID | Discloser and disclosee each sign or seal the variant exchanged; the discloser gives proof of issuance and proof of disclosure | SHOULD | all | done | Each party signs its messages, and an answer holds the digest of what it answers; `Ipex::verify` is proof of issuance and `ipex::fulfils` proof that the grant discloses what was offered (`k8.rs an_exchange_runs_apply_offer_agree_grant_admit`) | - |
| Issuer Commitment Rules | The issuer signs or seals the SAID of the most compact form | MUST | issuer | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: the registry event the issuer's log anchors names the digest of the most compact form | - |
| Issuer Commitment Rules | The issuer also signs or seals other variants | SHOULD | issuer | done | The one seal commits to every form (`k6.rs a_credential_with_no_registry_is_issued_by_a_seal_of_its_digest`); a signature or seal on another form, the metadata form included, is checked by `ipex::committed_credential` (`k8.rs commitments_and_contingent_disclosure_are_checked`) | - |
| Issuer Commitment Rules | Proof of disclosure expands the most compact form block by block, each block verified against its SAID | MAY | verifier | done | `k6.rs the_specifications_credentials_compact_and_expand_block_by_block` | - |
| Disclosure-specific (Bespoke) Issued ACDCs | A discloser may issue its own ACDC with an edge to the one it discloses | MAY | holder | done | An ACDC with an edge can be issued (`RU::a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked`). `k15.rs a_group_averages_a_property_of_the_credentials_its_edges_point_to`: `Credential::at` reads the part of the far ACDC that a JSON Pointer or a SAD path names, and `Edge::properties` gives the fields of an edge block where such a reference sits | K15 |

## Registries (transaction event logs)

The specification defines one registry: `rip`, `upd` and `bup` events with ACDC version 2 version strings. The crate has keripy version 1's `vcp`, `iss` and `rev`, which this specification does not contain. A row is `partial` where the crate enforces the same rule on the version 1 shape.

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Overview | A transaction event is anchored in a key event log by a seal whose JSON form is `{"s", "d"}`; the CESR form is a couple under count code `-T` | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again`; `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: `Transaction::seal` and `anchor`; the couple is `Seal::Source` of `src/event.rs` | - |
| Validating transaction events | A registry has a unique identifier and belongs to the identifier whose log seals its events | definition | all | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: a registry is its `rip` digest and belongs to the `i` of that event | - |
| Validating transaction events | Registry events have no signature; the seal in the signed log takes the place of one | definition | all | done | `src/tel.rs`; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Validating transaction events | The verifier confirms the state by finding the seal in the issuer's log | definition | verifier | done | `Registries::process` refuses an event the log does not anchor; `AP::after_a_rotation_an_issuance_signed_by_the_old_key_is_refused` | - |
| Registry Message Types and Fields | The event types are `rip` (inception), `upd` (update) and `bup` (blindable update) | definition | all | done | `k6.rs the_specifications_registry_events_read_and_are_made_again` | - |
| Registry Inception event fields | `rip` has exactly `v, t, d, u, i, n, dt` in that order, with `n` equal to 0 | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again` | - |
| Update event fields | `upd` has exactly `v, t, d, rd, n, p, dt, td, ts` in that order (the field list writes `ta`; the descriptions and examples write `td`) | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again`: the label is `td` | - |
| Blindable Update event fields | `bup` has exactly `v, t, d, rd, n, p, dt, b` in that order | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again` | - |
| Version String, v field | A registry event's version string names the protocol `ACDC` | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again` | - |
| SAID, d field | `d` is the SAID of the event | MUST | all | done | `finish` in `src/tel.rs`; `KC::registry_events_match_byte_for_byte` | - |
| UUID, u field | `u` in `rip` is a nonce with about 128 bits of entropy | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again`; `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: `registry::incept` and `process` hold `u` to a nonce of 128 bits or more | - |
| Issuer, i field | `i` in `rip` is the issuer; a seal in another identifier's log is an endorsement, not issuance | MUST | all | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: the seal is looked for in the log of `i` only | - |
| Registry SAID, rd field | `rd` in every update is the SAID of the `rip` event, and an ACDC's `rd`, when given, has the same value | MUST | all | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`; `k6.rs a_chain_verifies_with_registries_schemas_and_groups_together` | - |
| Sequence number, n field | `n` is lowercase hex without leading zeros, starts at 0 and rises by one across the registry | MUST | issuer | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: one count across the registry | - |
| Prior event SAID, p field | `p` is the SAID of the event before it in the registry | MUST | issuer | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open` | - |
| Datetime, dt field | `dt` is an RFC 3339 date and time with microseconds and UTC offset, by the issuer's clock | MUST | issuer | done | `k6.rs the_specifications_registry_events_read_and_are_made_again`; `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: `cesr::datetime` | - |
| Transaction ACDC SAID, td field | `td` is the top-level `d` of the ACDC | definition | issuer | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open` | - |
| Transaction state, ts field | `ts` is one of a small set of text values, such as `issued` and `revoked` | MUST | issuer | done | `k6.rs a_registry_states_a_credential_issued_and_revoked_in_the_open`: the text is carried as the issuer wrote it; `verify` takes `issued` to mean issued | - |
| Blinded attribute, b field | `b` is the SAID of the blinded attribute block | MUST | issuer | done | `k6.rs a_blinded_registry_tells_the_state_only_to_whoever_holds_the_salt` | - |
| Blinded Attribute Block | The block is `d, u, td, ts` as CESR primitives joined in that order, with no labels | MUST | all | done | `k6.rs blinded_blocks_match_the_specification` | - |
| Blinded Attribute Block | A disclosed block is attached under count code `-a` or `--a`; one group may hold several | MUST | holder | done | `k6.rs blinded_blocks_match_the_specification`: `Blinded::attach` and `Blinded::read`, several to a group; `k16.rs a_party_gives_a_registry_of_the_specification_with_its_blocks`: `Registries::replay` sends each disclosed block with its update, and for one credential only that credential's blocks and the placeholders | - |
| Calculating the SAID of the serialized Blinded Attribute block | The block's SAID is the digest of the joined text with the first slot filled with `#` | MUST | all | done | `k6.rs blinded_blocks_match_the_specification`: against the blocks of the specification | - |
| Blinded Attribute Block | An empty `td`, `ts` or `u` is the CESR empty primitive `1AAP`; `ts` uses a CESR tag or text code | MUST | all | done | `k15.rs an_empty_value_in_a_blinded_block_is_the_empty_primitive`: an empty `u`, `td` or `ts`, and an empty digest in a bound block, is `1AAP`; a state is a tag or a text primitive. `k6.rs blinded_blocks_match_the_specification` holds the placeholders of the specification | K15 |
| Blinded Attribute Block, UUID | `u` has about 128 bits of entropy; a `u` derived from a shared salt and the sequence number keeps that strength | MUST | issuer | done | `k6.rs a_blinded_registry_tells_the_state_only_to_whoever_holds_the_salt`; `k6.rs a_salt_stretches_to_the_keys_of_the_specification`: `registry::blind` derives it at the path of the sequence number | - |
| Blinded State Disclosure | Each new event raises the sequence number, and so the blind, whether or not the state changes | MUST | issuer | done | `k6.rs a_blinded_registry_tells_the_state_only_to_whoever_holds_the_salt` | - |
| Blinded State Disclosure | The discloser finds the state by trying each possible `td` and `ts` against the published `b` | definition | holder | done | `k6.rs a_blinded_registry_tells_the_state_only_to_whoever_holds_the_salt`: `registry::unblind` | - |
| Registry Message Types and Fields | One registry may mix `upd` and `bup` events | MAY | issuer | done | `k6.rs a_blinded_registry_tells_the_state_only_to_whoever_holds_the_salt` | - |
| Bound Blinded Attribute Block | The bound block is `d, u, td, ts, bn, bd`, attached under `-b` or `--b` | MUST | all | done | `k6.rs blinded_blocks_match_the_specification`; `k6.rs a_bound_update_names_a_key_event_the_recipient_log_holds` | - |
| Bound Issuee Key Event fields | `bn` and `bd` are the sequence number and SAID of the recipient's latest key event when the update is published; placeholders are 0 and `1AAP` | MUST | issuer | done | `k6.rs a_bound_update_names_a_key_event_the_recipient_log_holds`: `verify` looks for the key event in the recipient's log | - |

## Annex: bulk issuance

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Basic Bulk Issuance Procedure | The issuer anchors a seal for the set, directly or through a registry whose update names the aggregate `B` in `td` | MUST | issuer | done | `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`: `bulk::Set::seal`, or a registry update whose `td` is the aggregate | - |
| Basic Bulk Issuance Procedure | `B` is the digest of the joined blinded digests, each the digest of a blinding nonce joined to one ACDC's SAID | definition | all | done | `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`: `bulk::blinded` and `bulk::aggregate` | - |
| Basic Bulk Issuance Procedure | Source only: joins are over CESR text; one digest algorithm for the whole set; path indices are lowercase hex without leading zeros; the blinding nonce is derived at path `k.` | MUST | issuer | done | `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`; `k6.rs a_salt_stretches_to_the_keys_of_the_specification` | - |
| Basic Bulk Issuance Procedure | A bulk registry uses `bup`, and the holder does not disclose the registry SAID before the terms are agreed | SHOULD | all | done | `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`: the test registry is a `bup` one; `Credential::metadata` leaves `rd` out | - |
| Basic Bulk Issuance Procedure | The verifier computes the ACDC's SAID and its blinded digest, finds it in the list, computes `B` and finds the seal | definition | verifier | done | `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`: `bulk::verify` | - |
| Independent Registry Bulk-Issued ACDCs | Each copy with its own recipient identifier gets its own registry, and each registry event is anchored | MUST | issuer | done | `k6.rs a_bulk_issued_set_is_one_commitment_to_many_unlinkable_copies`: `bulk::issue_each` | - |
| Independent Registry Transaction Event Seals Using Merkle Tree Roots | One seal may be the root of a Merkle tree over many registry events | MAY | issuer | done | `Registries::process_in_tree` takes a registry event whose digest a proof shows under a root the issuer's log anchors, in a Merkle tree root seal or a typed seal. `merkle.rs one_root_seal_anchors_the_events_of_many_registries`. The tree is the one of `src/merkle.rs`, not a sparse tree | - |

## Annex: message types and serialization

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Ordered Nested Field Maps | JSON is a serialization of an ACDC | definition | all | done | `src/said.rs`, `src/acdc.rs`; `KC::a_credential_with_a_registry_and_a_source_matches_byte_for_byte` | - |
| Ordered Nested Field Maps | CBOR and MessagePack are serializations of an ACDC | definition | all | done | `k15.rs a_credential_is_written_in_cbor_and_messagepack`: a version 2 credential is written and read in JSON, CBOR, MessagePack and the CESR-native form (`Credential::from_bytes`), with its compact form and its digest in each. A version 1 credential is JSON | K15 |
| Message Type Table | The message types are `acm`, `act`, `acg`, the section types `sch`, `att`, `agg`, `edg`, `rul`, and the registry types | definition | all | done | `k6.rs a_section_travels_as_a_message_of_its_own`; `k6.rs the_specifications_registry_events_read_and_are_made_again`, with `k4.rs` for `acm`, `act`, `acg` | - |
| ACDC of type acm in CESR native format | A CESR-native `acm` is a field map under `-G` or `--G`, fields in the top-level order, `v, d, i, s` required | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry` | - |
| ACDC of type act in CESR native format | An `act` is fixed fields under `-F` or `--F`: `v, t, d, u, i, rd, s, a, e, r`, all present, empty where unused | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry` (`Credential::fixed`) | - |
| ACDC of type acg in CESR native format | An `acg` is fixed fields with `A` in place of `a` | MUST | all | done | `k6.rs the_aggregate_identifier_matches_the_specification`: with the aggregate as its identifier or as a list | - |
| ACDC as a top-level set of fixed fields | Empty values are the empty text primitive, the empty map group or the empty list group (the text gives both `1AAK` and `4BAA` for an empty primitive) | MUST | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`: empty text is `1AAP` and an empty section is the empty map group, as keripy writes them | - |
| ACDC as a top-level field map | The CESR-native version field gives protocol and versions, not serialization or size | definition | all | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry` | - |
| Section Message top-level fields | A section message has `v, t, d`, then its one section field; every field is present | MUST | all | done | `k6.rs a_section_travels_as_a_message_of_its_own` | - |
| Section Message top-level fields | The section's own SAID equals the section value in the ACDC's most compact form | MUST | verifier | done | `k6.rs a_section_travels_as_a_message_of_its_own` | - |

## Totals

Rows in the tables above, which follow the ACDC specification:

| status | rows |
|---|---|
| done | 165 |
| partial | 0 |
| missing | 0 |
| out of scope | 2 |
| all | 167 |

## Registry rules that are not in the ACDC specification

These come from `draft-pfeairheller-ptel` (read) and from keripy version 1. The ACDC specification does not cite either. They are not counted in the totals.

| § (PTEL draft) | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Configuration | A registry inception `vcp` with `NB` in `c` has no backers, and its credentials use `iss` and `rev` | definition | issuer | done | `tel::registry_incept`, `Registries::process`; `KC::registry_events_match_byte_for_byte` | - |
| Simple Credential Issuance, Revocation | `iss` at sequence number 0, then `rev` at 1 naming the issuance as prior | definition | issuer | done | `src/tel.rs`; `RU::a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Transaction Event Log | A registry event has an attachment naming the key event that anchors it, as a sequence number and digest couple | definition | issuer | done | `Registries::process_message` checks the event at the place the couple names: its digest, and that it anchors the registry event; without the couple the issuer's log is searched. `k9.rs a_registry_with_backers_takes_events_its_backers_sign`, `registry_events_travel_with_their_attachments` | - |
| Registry Inception Event | A `vcp` without `NB` lists backers in `b` (keripy adds the threshold `bt`) | definition | issuer | done | `tel::registry_incept_backed`; keripy's bytes in `k9.rs registry_events_with_backers_are_keripys_byte_for_byte` | - |
| Registry Rotation Event | `vrt` adds backers with `ba` and removes them with `br`, chained by `p` | definition | issuer | done | `tel::registry_rotate`, `Registries` (`vrt`); keripy's bytes, and `k9.rs registry_rotation_and_backed_events_keep_their_rules` | - |
| Credential Issuance, Revocation Event | `bis` and `brv` name the management event in force in `ra` (`i, s, d`) | definition | issuer | done | `tel::backed_issue`, `tel::backed_revoke`; keripy's bytes, and `k9.rs a_registry_with_backers_takes_events_its_backers_sign`: `ra` must name a management event the registry holds | - |
| Verifiable Credential TELs | `iis`, `irv`, `ibs`, `ibr` hold the credential's digest in `vi` when its identifier is not its SAID | definition | issuer | done | `tel::with_digest`; `k9.rs a_credential_named_by_another_identifier_carries_its_digest`. keripy does not build these four and the draft gives no example: `vi` is placed after `i` | - |
| Self-Addressing Identifiers in a TEL | Backers sign each credential event, indexed into the backer list at that point (the draft states this in one sentence and gives no rule for thresholds or receipts) | `unverified` | verifier | done | keripy's rule: the signatures, each indexed into the list of the management event `ra` names, reach that event's `bt`, or the event waits (`Wait::Backers`). `k9.rs a_registry_with_backers_takes_events_its_backers_sign` | - |
| Self-Addressing Identifiers in a TEL | A backer signs each event, indexed into the backer list at that point (the draft names no backer service; keripy 1.3.6 has none) | `unverified` | witness | done | A witness named as a backer signs, at its place, an event its issuer's log anchors and that lacks nothing else, and answers the issuer with the event and its signature (`Witness::back_registry`); it signs nothing before the anchor, and backs only issuers it would sign key events for. `k9.rs a_witness_backs_a_registry_that_names_it`, `k18.rs a_witness_answers_a_registry_event_it_backs_with_its_signature` | - |

## What row K6 left

Row K6 built the specification's credential, registry, schema handling, edge and rule trees, selective disclosure and bulk issuance. What it left, each stated in its row above:

- The Merkle-root forms of the aggregate and of the registry seal, which are optional. Row K11 built both on the tree of `src/merkle.rs`.
- Registrars and observers, which are services. Row K14 built both.
- A schema reference by OOBI URL, which needs the messages of K7.
- `AVG` and `WAVG` decide validity as `AND` does. The value they average is named by a schema or a governance framework, so the caller reads it.
- A schema with no `version` is accepted, and a schema whose compact variant is not first in its `oneOf` is accepted. The specification's own examples do both.
- The specification names the derivation paths for nonces and not the function. The crate uses keripy's (Argon2id). It reproduces the keys of the specification's examples from their salt; the example blinds could not be reproduced, because their salt is not given.
- The path of a nested block in a bulk-issued copy, `k/0/j`, is the crate's reading: the specification gives `k/0` for the attribute section and no rule below it.
- A credential is written as JSON or CESR-native, not CBOR or MessagePack.

## What the roadmap missed or misordered

**Which version the crate's credential matches.** The crate's credential and registry match keripy version 1 practice only. They do not match the specification's current version, which is ACDC 2.0, and the specification defines no version 1 shape to match: it requires a version 2 implementation to read the version 1 version string and says nothing else about version 1. The differences, each checked in the source:

- The version string is `ACDC10JSON......_`; the specification's is `ACDCCAACAAJSON....` with the CESR genus version.
- The registry reference is `ri` and names a `vcp` event; the specification's is `rd` and names a `rip` event.
- The top-level `d` is computed over the expanded credential. The specification computes it over the most compact form, so the SAID of the same credential differs, and so does every edge that names it.
- There is no `t` and no `A`.
- Registry events are `vcp`, `iss`, `rev` with `KERI10JSON` version strings and a seal of `{i, s, d}`. The specification's are `rip`, `upd`, `bup` with ACDC version strings and a seal of `{s, d}`.

**What that means for row K8.** K8 is listed last, as a change of format. For ACDC it is the specification itself. Every K5 item (compact forms, the most compact SAID, sections given by SAID, selective disclosure) is defined on the version 2 shape, and so is the only registry the specification has. Building K5 on the version 1 shape first produces SAIDs and registry events that K8 then replaces. The credential and registry part of K8 should come before K5, or be built with it, and the version 1 shape kept as a second reader for keripy's vectors.

**Row K4 has no basis in the ACDC specification.** The specification has no backers, no registry rotation and none of `vcp`, `vrt`, `bis`, `brv`. They exist in keripy version 1 and in the PTEL draft of 2023, which the specification does not cite. K4 is conformance to keripy version 1, not to the specification. The registry the specification does require, with blindable state (`bup`, the blinded and bound attribute blocks, count codes `-a` and `-b`), is in no row by name; this table assigns it to K8.

**Requirements no row covers.** Row K6 built the first, second and fourth of these.

- Bulk issuance (annex): the aggregate `B`, the blinded inclusion proof, and one registry per copy. Seven rows marked `new`. It depends on salt-derived nonces, which the roadmap puts in K9 for keys only.
- Salt derivation is needed before K9 for three ACDC features: the blind of a `bup` event, the `u` values of a selectively disclosable ACDC, and bulk issuance. K9 names key sequences and encryption at rest, not nonces.
- Registrars and observers. The specification describes them as the way a verifier checks state without reaching the issuer. They are services, so they belong in a sibling crate, but no row names them. Row K14 built them in `openkeri-serve`.
- Issuance with no registry, where the issuer's log anchors the ACDC's SAID directly. Today `verify` reports such a credential as not issued. Assigned to K6.
- The CESR codes the registry needs (`1AAP`, the tag and text codes for `ts`, count codes `-T`, `-a`, `-b`, `-F`, `-G`, `-I`, `-J`) must be in K1's code tables before the registry part of K8.

**Gaps in what was built at version 0.1.1.** These were verification holes, not future features. The first row of fixes closed them as stated under each:

- A recipient is never checked on an edge. The specification's default (`I2I`) requires that the issuer of a credential be the recipient of the credential its edge points to. `verify` did not compare them, so a credential chained to one issued to another party verified. Fixed: `I2I`, `NI2I` and `DI2I` are applied, with the specification's default when an edge states none; any other operator is reported.
- An edge the crate cannot read is skipped without a problem reported: a compact `e`, a compact or simple compact edge (text in place of a block), and an edge inside a nested group. keripy's own version 1.0.0 vector writes `e` as a list of simple compact edges, so that credential verified without its source being followed. Fixed: each is reported as a problem. Reading them remains missing.
- `verify::credential` trusts the caller's `resolve` to return the credential an edge names. Only the `api` resolver matched by SAID. Fixed: a credential whose SAID is not the one the edge names is refused.

**IPEX.** The ACDC section is non-normative and the separate draft adds nothing to it: neither defines message fields, states, timeouts or errors. K7 calls for IPEX "as a state machine"; the state machine will have to be taken from keripy's behavior and named as such, not from a specification. The `exn` message it rides on (K6) must exist first, which the roadmap already orders correctly. Witness agreement and multi-signature coordination, grouped with IPEX in K7, are not in the ACDC specification.

**Inconsistencies in the specification** that a build will have to decide and record: whether `t` is required for `acm` in JSON; the transaction target label, `ta` in the field table and `td` everywhere else; the sequence number label of `rip`, `n` in the field list and `s` in the sentence after it; the empty primitive, `1AAK` in one annex paragraph and `4BAA` in the next and `1AAP` in the registry section; and the page lagging its own source on bulk issuance and the date format.
