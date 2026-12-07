# KERI conformance

## The specification read

- **Title:** Key Event Receipt Infrastructure (KERI) (page title: "KERI specification"), Trust over IP Foundation.
- **Revision shown on the page:** "Specification Status: v1.1". DOI shown: `https://doi.org/10.5281/zenodo.18887102`.
- **Date:** the page shows no date. The source repository's latest commit when read was `fbdd4a6` of 28 August 2026.
- **URL read:** `https://trustoverip.github.io/kswg-keri-specification/`, on 6 December 2026. The address first given, `https://trustoverip.github.io/tswg-keri-specification/`, answers "Site not found": the repository was renamed `trustoverip/kswg-keri-specification`.
- **Formats the revision describes:** every example carries the version 2 version string (`KERICAACAAJSON....`), and the message set includes `pro`, `bar` and `xip`. The crate writes version 1 events (`KERI10JSON......_`), which the specification calls the legacy format.

Columns: `binds` is the party the requirement falls on (`both` is controller and validator). `status` is the crate at branch `k0-conformance`. `evidence` names a test as `file.rs test_name`, or a source file where no test shows it. `row` is the roadmap row that builds what is lacking; `-` where nothing is lacking.

### Not read

- **Figures.** The page's diagrams are images; none was read.
- **Terms and Definitions.** The page lists the term names; the definition bodies are drawn from an external glossary and are not in the page text, apart from "Python dict" and "SAIDive".
- **Referenced documents.** The CESR specification (normative reference 1), RFC 8949, MessagePack, RFC 3339 and the informative references were not read here. CESR is the subject of `cesr.md`.
- **Example values.** The JSON examples were read for their field shapes. Their digests and signatures were not recomputed: they are version 2 events, which the crate does not write.

## Front matter (Introduction, Scope, Normative references, Terms and Definitions)

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Scope | An implementation depends on no more than libraries for random numbers, digests and signatures | definition | both | done | `Cargo.toml`: `ed25519-dalek`, `blake3`, `serde_json`; no source of randomness, seeds come from the caller | - |
| Scope | The protocol supports more than one algorithm for keys, signatures and digests (agility) | definition | both | partial | `k3.rs a_log_runs_on_ecdsa_keys_and_other_digests`: Ed25519 and both ECDSA curves for keys and signatures, nine digest codes. Ed448 is carried and not computed | K3 |
| Normative references | CESR, CBOR (RFC 8949), MessagePack, JSON, RFC 3339 date-times and Blake3 are normative | definition | both | partial | JSON and Blake3 only; see `cesr.md` | K2 |

## KERI foundational overview

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Controller Application | The controller protects key pair generation, key storage, event generation, event signing and event validation | SHOULD | controller | partial | Events are generated, signed and validated (`src/event.rs`, `src/keys.rs`, `src/kel.rs`); no key generation from entropy, no key storage | K10 |
| Controller Application | An agent may hold encrypted key storage and run validation for the controller | MAY | controller | missing | No key storage | K10 |
| Indirect exchange | A controller may designate a witness pool for its identifier and change it at will through key events | MAY | controller | done | `rules.rs a_rotation_changes_the_witnesses_and_the_new_ones_receipt_it` | - |
| Indirect exchange | Each witness signs a receipt of each event it witnesses and exchanges it with the other witnesses | definition | witness | missing | Receipts are checked, never issued: the crate has no witness role | K8 |
| Indirect exchange | A validator may run a pool of watchers, which no key event designates | MAY | watcher | missing | No watcher role | new |
| Indirect exchange | Watchers may exchange receipts and run the witness agreement algorithm among themselves | MAY | watcher | missing | No watcher role | new |
| Indirect exchange | First seen: the first version of an event a watcher receives is its only true version | definition | watcher | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork` | - |
| Indirect exchange | A variant event counts as duplicity only when it is fully signed and witnessed | MUST | watcher | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork` (an unsigned contradiction is refused and is no fork) | - |
| Indirect exchange | A juror records evidence of duplicity and gives it to others; a judge weighs that evidence | MAY | watcher | partial | `Kel.forks` holds the evidence (`src/kel.rs`); nothing exchanges it or weighs evidence from others | new |
| Indirect exchange | A validator trusts a key state with no evidence of duplicity and does not trust one with evidence until it is reconciled | MUST | validator | done | `rules.rs a_credential_of_an_issuer_whose_log_forks_does_not_verify`; `api.rs a_fork_in_the_issuers_log_fails_its_credentials` | - |
| End-verifiable | What a verifier needs to verify is under the verifier's own control | MUST | validator | done | `api.rs two_parties_chained_credentials_verify_with_no_keys`: verification takes text only, no keys and no network | - |
| Self-certifying identifier | A basic identifier with no rotation is abandoned once its key is weak or compromised | MUST | controller | done | `src/kel.rs` `KeyState::transferable`: a `B` identifier takes no event after inception | - |
| Qualified Cryptographic Primitives | Every cryptographic primitive is expressed in CESR with a code that names its algorithm | MUST | both | partial | Six codes (`codes.rs primitives_round_trip_and_refuse_what_is_malformed`); the code tables are in `cesr.md` | K2 |
| CESR Encoding | Primitives convert without loss between text, binary and raw forms | definition | both | partial | Text and raw only; see `cesr.md` | K2 |
| KERI's secure bindings | A public key is derived from its private key by a one-way function of about 128 bits of strength | MUST | controller | done | `keripy_events.rs keys_and_next_key_digests_match` (Ed25519) | - |
| KERI's secure bindings | Private key material is kept secret; a salt of about 128 bits may be stretched into a sequence of keys | MUST | controller | missing | Seeds pass through the caller in the clear; no salt derivation | K10 |
| KERI's secure bindings | The incepting information includes the list of qualified public keys; the identifier is normally the digest of that information | MUST | both | done | `keripy_events.rs inception_events_match_byte_for_byte`; `src/kel.rs` `inception_state` | - |
| KERI's secure bindings | With one key, the identifier may be the qualified public key itself, transferable or not | MAY | both | done | `keripy_events.rs inception_events_match_byte_for_byte` | - |
| KERI's secure bindings | The identifier's code says which kind of identifier it is | definition | both | done | `k3.rs a_log_runs_on_ecdsa_keys_and_other_digests`: a digest of any algorithm, or a key of any algorithm that can or cannot rotate | - |
| Tetrad bindings | An inception includes the controlling keys and a threshold and is signed by keys that meet it | MUST | both | done | `keripy_logs.rs a_weighted_log_with_too_few_signatures_is_refused` | - |
| Tetrad bindings | A transferable inception includes digests of the next keys and a next threshold | MUST | controller | done | `keripy_events.rs inception_events_match_byte_for_byte` | - |
| Tetrad bindings | A non-transferable identifier may have a log of one inception with an empty next list | MAY | both | done | `rules.rs an_abandoned_identifier_takes_no_further_events` | - |
| Tetrad bindings | A rotation reveals the pre-rotated keys, is signed by them to the prior next threshold, and commits to new next digests and threshold | MUST | both | done | `rules.rs a_rotation_to_a_key_that_was_not_committed_to_is_refused` | - |
| Tetrad bindings | A rotation to an empty next list abandons the identifier | MAY | both | done | `k5.rs rotations_may_add_keys_hold_keys_back_and_keep_keys_that_only_rotate`: a rotation to an empty next list is accepted, and the event after it is refused | - |
| Tetrad bindings | Each event's sequence number is one more than the last, and each event after inception holds the digest of the event before it | MUST | both | done | `rules.rs events_out_of_order_or_with_a_wrong_prior_are_refused` | - |
| Tetrad bindings | There is at most one valid log for an identifier; with duplicity that cannot be reconciled a validator relies on none | MUST | validator | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork`; `Kel::is_duplicitous` | - |
| Autonomic Namespaces | An identifier may be the prefix of a longer namespaced identifier; a library takes the prefix out to use it | definition | both | missing | No reading of a namespaced identifier | new |

## KERI data structures and labels

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Data structure format | A field map serializes in the order its fields were created; the kinds are JSON, CBOR, MessagePack and native CESR | definition | both | done | `k4.rs a_log_runs_on_version_2_events_in_each_kind`: JSON, CBOR, MessagePack and the CESR-native form, each in field order | - |
| Field labels | A field label never changes its value type from one context to another | MUST | both | done | `src/event.rs` builders; `src/said.rs` typed readers `text`, `texts`, `hex` | - |
| Field labels | Field order is enforced in every structure | MUST | both | done | `k1.rs an_event_with_a_field_added_missing_or_out_of_place_is_refused` for events; a seal is held to the labels of its kind in their order (`src/seal.rs` `Seal::read`), and an event that anchors a seal out of order is refused (`k5.rs every_kind_of_seal_is_built_read_anchored_and_found`); an attachment group is read item by item in the order its count code fixes (`src/event.rs` `Message::attach`) | - |
| Special label ordering | Every top-level field of a message type is required and appears in that type's order | MUST | both | done | `k1.rs an_event_with_a_field_added_missing_or_out_of_place_is_refused`, for the event types the crate reads | - |
| Version string field | `v` is the first field of every message body | MUST | both | done | `src/event.rs` `Message::parse_one` requires the body to open with `{"v":"` | - |
| Version string field | The version string is `KERIMmmGggKKKKSSSS.`: protocol, protocol version, CESR genus version, kind, size | MUST | both | done | `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes`: the specification's own events, read under `said::Version` and `event::Format` | - |
| Version string field | Each message body in a stream may use a different serialization kind | MAY | validator | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases`; `k4.rs a_native_message_is_found_in_a_stream_without_a_code_table_stated` | - |
| Legacy version string | An implementation of version 2 also reads the version 1 version string | MUST | validator | done | `keripy_logs.rs every_message_reads_and_writes_back_to_the_same_bytes` | - |
| Message type field | `t` is a three-character type: `icp rot ixn dip drt rct qry rpy pro bar xip exn` | MUST | both | partial | Six of the twelve: `icp rot ixn dip drt rct` (`src/event.rs`) | K7 |
| SAID fields | `d` is the digest of the block that holds it, by the SAID protocol | MUST | both | done | `keripy_events.rs an_event_whose_bytes_changed_is_refused`; `api.rs a_map_gets_its_own_digest_under_the_label_asked_for` | - |
| SAID fields | A nested block that has a SAID may be replaced by that SAID | MAY | both | missing | A credential compacts its nested blocks (`acdc::Credential::disclose`, row K6). No KERI message does: the messages with a nested block are the routed ones | K7 |
| SAID fields | In a key event `p` is the digest of the event whose sequence number is one less | MUST | both | done | `rules.rs events_out_of_order_or_with_a_wrong_prior_are_refused` | - |
| AID fields | `i` and `di` each hold an identifier that is a qualified primitive | MUST | both | done | `src/kel.rs` `inception_state` checks the code of `i`; `di` must name a log the validator holds | - |
| Sequence number field | `s` is hex with no leading zeros; it is 0 at inception and one more at each event after | MUST | both | done | `src/said.rs` `hex`; `rules.rs events_out_of_order_or_with_a_wrong_prior_are_refused` | - |
| Sequence number field | The largest sequence number is 2^128 - 1 | MUST | both | done | `k5.rs a_sequence_number_runs_to_128_bits`: 2^128 - 1 in an event, in the CESR-native form and in a seal; one more bit is refused | - |
| Threshold fields | `kt` and `nt` are a hex count (M of N) or a list of fractional weights | MAY | both | done | `codes.rs thresholds_read_write_and_count_exactly` | - |
| Key list field | `k` is a list of qualified public keys and is never empty | MUST | both | done | `src/kel.rs` `key_terms`; `src/event.rs` `incept` | - |
| Next key digest list | An empty `n` at inception makes the identifier non-transferable: no more events | MUST | validator | done | `rules.rs an_abandoned_identifier_takes_no_further_events` | - |
| Next key digest list | An empty `n` in a rotation abandons the identifier: no more events | MUST | validator | done | `k5.rs rotations_may_add_keys_hold_keys_back_and_keep_keys_that_only_rotate` | - |
| Backer threshold field | `bt` is a hex count: that many backers in the list support an event for it to be valid | MUST | validator | done | `rules.rs an_event_needs_receipts_from_enough_of_its_witnesses` | - |
| Backer threshold field | A ledger registrar backer may show support by anchoring the event on its ledger | MAY | validator | missing | Witness signatures are the only support counted | new |
| Backer threshold field | With an empty backer list `bt` is 0 | MUST | both | done | `src/kel.rs` `witness_terms`. The crate also refuses `bt` of 0 with witnesses, which the specification does not ask | - |
| Backer list | No identifier appears twice in a backer list | MUST | both | done | `src/kel.rs` `witness_terms` | - |
| Backer list | A witness identifier is a non-transferable qualified public key | MUST | both | done | `k1.rs a_witness_with_a_transferable_key_is_refused` | - |
| Backer remove list | No identifier appears twice in `br`; removals are applied before additions | MUST | both | done | `k5.rs a_backer_is_removed_or_added_once_and_an_addition_already_there_is_skipped` | - |
| Backer add list | No identifier appears twice in `ba`; additions are appended in order, skipping any already in the list | MUST | both | done | `k5.rs a_backer_is_removed_or_added_once_and_an_addition_already_there_is_skipped`: an addition the list holds after the removals is skipped; one removed in the same event is appended | - |
| Configuration traits | A validator drops any event that breaks a constraint its log's traits impose | MUST | validator | done | `k5.rs each_configuration_trait_binds_the_log_that_states_it`: `EO`, `DND` and `RB` each refuse the event that breaks them, and a rotation that states an inception-only trait is refused. Anchoring to a registrar's ledger is K9 | - |
| Configuration traits | `EO`, `DND` and `DID` appear at inception only; `RB` and `NRB` may also appear in a rotation | MUST | both | done | `k4.rs the_two_versions_keep_their_own_fields`: a version 2 rotation carries `c`; `EO`, `DND` or `DID` in a rotation is refused; `RB` and `NRB` are carried into the key state and not acted on | - |
| Configuration traits | When two traits in one list conflict, the later one holds | definition | validator | done | `k5.rs each_configuration_trait_binds_the_log_that_states_it`: of `RB` and `NRB` in one list the later holds (`KeyState.registrar_backers`) | - |
| Configuration traits | `EO`: a validator drops every non-establishment event of the log | MUST | validator | done | `k5.rs each_configuration_trait_binds_the_log_that_states_it` | - |
| Configuration traits | `DND`: a validator drops every delegated event whose delegator has the trait | MUST | validator | done | `k5.rs each_configuration_trait_binds_the_log_that_states_it` | - |
| Configuration traits | `DID`: validators may treat a delegate as its delegator | MAY | validator | done | `k5.rs each_configuration_trait_binds_the_log_that_states_it`: `Log::principal` gives the delegator, and so on up, for as long as each delegator states `DID` | - |
| Configuration traits | `RB`: the backer list names ledger registrars, and the event carries a registrar backer seal for each | MUST | both | missing | Not read | new |
| Configuration traits | `NRB`: the backer list names witnesses again; where both appear the last one holds | MUST | both | missing | Not read | new |
| Seals | In a JSON, CBOR or MessagePack message a seal is a field map | MUST | both | done | `src/event.rs` `seal`; `keripy_logs.rs a_delegated_identifier_is_accepted_only_after_its_delegator_anchors_it` | - |
| Seals | As an attachment, or inside a native CESR message, a seal is CESR under its seal count code (`-Q -R -S -T -U -V -W` and the big forms) | MUST | both | done | `k5.rs every_kind_of_seal_is_built_read_anchored_and_found`: as attachments all seven kinds are written and read under their count codes of the version 2.00 table, and the couple and triple under `-G` and `-I` of version 1.00; inside a native key event, `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes` | - |
| Digest seal | `d`: the digest of an external item, its SAID where it has one | definition | both | done | `k5.rs every_kind_of_seal_is_built_read_anchored_and_found`: `Seal::digest`, and `Kel::find_seal` finds the event that anchors it | - |
| Merkle Tree root digest seal | `rd`: the root of a Merkle tree of digests | definition | both | partial | Carried in `a` as an opaque map; no tree and no inclusion proof | new |
| Source Event seal | Fields in the order `s`, `d`; the identifier comes from the context | MUST | both | done | `k5.rs every_kind_of_seal_is_built_read_anchored_and_found`: `Seal::source` as a map in `a`, held to the order `s`, `d`, and resolved in the log its context gives (`Log::resolve_for`); as an attachment on a delegated event and on a receipt (`k5.rs a_delegated_event_waits_for_its_delegators_seal`) | - |
| Key Event seal | Fields in the order `i`, `s`, `d`: an event of another log | MUST | both | done | `src/event.rs` `seal`; `Kel::anchor_of`; `keripy_logs.rs a_delegated_identifier_is_accepted_only_after_its_delegator_anchors_it` | - |
| Latest establishment event seal | `i` alone: the latest establishment event of that identifier | definition | both | done | `k5.rs every_kind_of_seal_is_built_read_anchored_and_found`: `Seal::last`, and `Log::resolve` gives the latest inception or rotation the log holds | - |
| Registrar Backer seal | Fields `bi`, `d`; required with `RB`, in the same establishment event that lists the registrar | MUST | both | missing | Not read | new |
| Registrar Backer seal | The first seal in the list with a given `bi` is the one that counts; `d` is the SAID of the registrar's metadata, which a `bar` message may carry | MUST | validator | missing | Not read | new |
| Typed seal | Fields in the order `t`, `d`; `t` is a seven-character type and version under CESR code `Y` | MUST | both | done | `k5.rs every_kind_of_seal_is_built_read_anchored_and_found`: `Seal::typed` takes a `Y` primitive of seven characters and a digest, in that order, anchored and attached under `-W` | - |
| Key event messages | A key event's type is one of `icp rot ixn dip drt` | MUST | both | done | `src/kel.rs` `Log::process` | - |
| Key event messages | A validator may drop an event with no signature by the current keys | MAY | validator | done | `keripy_logs.rs a_message_with_a_changed_signature_is_refused` | - |
| Key event messages | The examples serialize as JSON with no whitespace | definition | both | done | `src/said.rs` `serialize`; `Event::parse` refuses bytes that are not the compact form | - |
| Inception | `icp` fields, all required, in order `v t d i s kt k nt n bt b c a`; no others | MUST | both | done | `keripy_events.rs inception_events_match_byte_for_byte`; order and extra fields are not checked on a received event | - |
| Delegated Inception | `dip` fields in order `v t d i s kt k nt n bt b c a di`; no others | MUST | both | done | `k5.rs a_delegated_inception_and_an_interaction_are_held_to_their_fields`: a field added or out of place is refused when the event is read | - |
| Interaction | `ixn` fields in order `v t d i s p a`; no others | MUST | both | done | `k5.rs a_delegated_inception_and_an_interaction_are_held_to_their_fields` | - |
| Rotation | `rot` fields in order `v t d i s p kt k nt n bt br ba c a`; no others | MUST | both | done | `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes` (the version 2 shape, with `c`); `k4.rs the_two_versions_keep_their_own_fields`; the version 1 shape, which has no `c`, in `keripy_events.rs` | - |
| Delegated Rotation | `drt` has the fields of `rot`, no `di`, and is validated by the rules for delegated events | MUST | both | done | `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes` (the version 2 shape, with `c`); `k4.rs the_two_versions_keep_their_own_fields`; the version 1 shape, which has no `c`, in `keripy_events.rs` | - |
| Key event messages | Signatures and other attachments are attached with CESR attachment codes | MUST | both | partial | `-A -B -C -G` and the pipeline count `-V` (`keripy_logs.rs every_message_reads_and_writes_back_to_the_same_bytes`); the rest is in `cesr.md` | K2 |
| Receipt Message | `rct` fields in order `v t d i s`; `d`, `i`, `s` name the event receipted, and the body has no digest of its own | MUST | both | done | `keripy_events.rs rotation_interaction_receipt_and_delegated_events_match` | - |
| Receipt Message | Signatures and seals attached to a receipt are over the event it names, not over the receipt | MUST | validator | done | `k1.rs a_receipt_message_adds_its_receipts_to_the_event_it_names`; `k5.rs a_validator_whose_keys_rotate_endorses_an_event_under_the_keys_it_held` for signatures by identifiers whose keys rotate; `k5.rs a_delegated_event_waits_for_its_delegators_seal` for a seal | - |
| Routed Messages | A routed message has a route `r` and may have a return route `rr`; the types are `qry rpy pro bar xip exn` | MUST | both | missing | None is built | K7 |
| Routing Security | Query, reply and exchange carry data public to a log; prod and bare carry data sealed in a log, kept apart by type at the parser | definition | both | missing | None is built | K7 |
| Reserved field labels | Labels `u ri x p dt r rr q a` with their value types | definition | both | missing | None is built | K7 |
| UUID field | `u` is a random nonce of about 128 bits, which makes the message digest unique | definition | controller | missing | None is built | K7 |
| Prior event SAID field | In `exn`, `p` is the digest of the exchange message before it, or empty outside a transaction | MUST | both | missing | None is built | K7 |
| Exchange identifier field | `x` is the digest of the `xip` that opened the transaction, or empty outside one; a transaction opens with `xip` | MUST | both | missing | None is built | K7 |
| Datetime field | `dt` is ISO 8601 with microseconds and a UTC offset, as RFC 3339 | MUST | both | missing | No KERI message carries `dt`; the crate's registry events take a date as unchecked text | K7 |
| Route fields | `r` and `rr` are paths delimited by `/`; in an exchange the route names the transaction type and the step | definition | both | missing | None is built | K7 |
| Query Message | `qry` fields in order `v t d dt r rr q`, all required, no others | MUST | both | missing | None is built | K7 |
| Reply Message | `rpy` fields in order `v t d dt r a`, all required, no others | MUST | both | missing | None is built | K7 |
| Prod Message | `pro` has the fields of `qry`; it asks for data whose SAID is sealed in the source's log | MUST | both | missing | None is built | K7 |
| Bare Message | `bar` has the fields of `rpy`; it returns data whose SAID is sealed in the source's log | MUST | both | missing | None is built | K7 |
| Exchange Transaction Inception | `xip` fields in order `v t d u i ri dt r q a`, all required, no others | MUST | both | missing | None is built | K7 |
| Exchange Message | `exn` fields in order `v t d i ri x p dt r q a`, all required, no others | MUST | both | missing | None is built | K7 |
| Indexed Signatures | A signature is made over the serialized structure and attached in CESR | MUST | both | done | `keripy_events.rs a_signature_matches_and_verifies` | - |
| Indexed Signatures | An indexed signature on a message that is not a key event comes with a reference to the key state that made it (identifier, sequence number, digest), or the identifier alone for the latest state | MUST | both | partial | `rules.rs after_a_rotation_the_old_key_signs_nothing` checks a signature against the keys at a stated event (`verify::signed_at`); no attachment group carries the reference | K7 |
| Indexed Signatures | A controller signature has one index into the signing keys, and on a rotation may have a second into the prior next-key list | definition | both | done | `codes.rs indexed_signatures_take_the_short_form_when_they_can`; `rules.rs a_rotation_may_reveal_only_some_committed_keys_and_names_their_places` | - |
| Indexed Signatures | With two indices: digest the revealed key with the digest type of the prior commitment, compare, then verify the signature | MUST | validator | done | `k3.rs a_log_runs_on_ecdsa_keys_and_other_digests`: a SHA3-256 and a SHA2-512 commitment, and a key that was not committed to refused | - |
| Indexed Signatures | A witness signature has one index into the witness list in effect; the witness key is read from its identifier | MUST | validator | done | `rules.rs an_event_needs_receipts_from_enough_of_its_witnesses` | - |
| Indexed Signatures | Signatures on an inception or interaction meet the current threshold | MUST | validator | done | `keripy_logs.rs a_weighted_log_with_too_few_signatures_is_refused`; `rules.rs after_a_rotation_the_old_key_signs_nothing` | - |
| Indexed Signatures | Signatures on a message that is not a key event meet the threshold of the establishment event referenced | MUST | validator | partial | `verify::signed_at` (`rules.rs after_a_rotation_the_old_key_signs_nothing`); no message type uses it | K7 |
| Indexed Signatures | Signatures on a rotation meet both the current threshold and the prior next threshold | MUST | validator | done | `rules.rs a_rotation_may_reveal_only_some_committed_keys_and_names_their_places` | - |
| Indexed Signatures | With a witness list that is not empty, witness signatures meet the witness threshold | MUST | validator | done | `rules.rs an_event_needs_receipts_from_enough_of_its_witnesses` | - |
| Indexed Signatures | An event with some signatures but too few is held in escrow until more arrive, on the event or on a receipt | SHOULD | validator | done | `k5.rs an_event_with_too_few_signatures_waits_for_more`: `Log::receive` holds it (`Escrow::PartlySigned`) until a second copy or a receipt message brings enough; with no signature that verifies it is refused | - |
| Indexed Signatures | A message with no verifiable controller signature is dropped and never held in escrow | MUST | validator | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork`; `keripy_logs.rs a_message_with_a_changed_signature_is_refused` | - |
| Non-indexed signatures | A signature with no index comes in a CESR group with what is needed to verify it, such as the public key | MUST | both | partial | Couples of a witness key and its signature under `-C` (`rules.rs an_event_needs_receipts_from_enough_of_its_witnesses`); no other group | K2 |
| Endorsements | A signature by an identifier that is neither controller nor witness carries the endorser's identifier and what is needed to find its key state | MUST | both | done | `k5.rs a_validator_whose_keys_rotate_endorses_an_event_under_the_keys_it_held`: an endorsement names its signer and the establishment event whose keys signed (`-F`, `-D`, `-X`, `-N`), or the signer alone (`-H`, `-Y`), and is checked against the signer's log; a couple by a key that is no witness is verified too | - |
| Sealing | A seal holds a digest, or digest proof, of the sealed data; the SAID where the data has one | MUST | controller | done | `src/event.rs` `seal`; `rules.rs a_credential_verifies_when_issued_and_fails_when_revoked` | - |
| Sealing | A delegator approves a delegated event by sealing its digest; the validator needs only an attached reference to the sealing event | definition | validator | done | `keripy_logs.rs a_delegated_identifier_is_accepted_only_after_its_delegator_anchors_it` | - |
| Receipt Signatures | A validator finds its copy of the receipted event and verifies the receipt's signatures as if attached to it | MUST | validator | done | `k1.rs a_receipt_message_adds_its_receipts_to_the_event_it_names`; `k5.rs receipts_wait_for_their_event_and_an_event_waits_for_its_receipts` | - |
| Receipt Signatures | A validator may hold a receipt in escrow for an event it has not yet received | MAY | validator | done | `k5.rs receipts_wait_for_their_event_and_an_event_waits_for_its_receipts` (`Escrow::Receipt`); the escrow has a limit (`Log::escrow_limit`) | - |
| Receipt Seals | A receipt may carry an attached seal source reference that points to the sealing event in the sealer's log | definition | validator | done | `k5.rs a_delegated_event_waits_for_its_delegators_seal`: a couple points into the delegator's log, a triple names the sealer; the sealing event is checked to anchor the receipted event before the seal is kept | - |

## KERI key management

The keypair labeling convention (the indices `i`, `j`, `k` and `H(A)`) is notation and asks nothing of an implementation; it has no row.

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Labelling the digest | Each pre-rotated public key is hidden as a qualified digest of that key | MUST | controller | done | `keripy_events.rs keys_and_next_key_digests_match` | - |
| Pre-rotation | Each establishment event lists the current keys, their threshold, the next-key digests, their threshold, and the identifier | MUST | both | done | `src/kel.rs` `key_terms`; `keripy_events.rs inception_events_match_byte_for_byte` | - |
| Pre-rotation | An integer threshold is M of N over the key list | definition | both | done | `src/kel.rs` `key_terms`; `codes.rs thresholds_read_write_and_count_exactly` | - |
| Pre-rotation | A non-establishment event is signed, to the threshold, by the current keys of the latest establishment event | MUST | both | done | `rules.rs after_a_rotation_the_old_key_signs_nothing` | - |
| Inception event pre-rotation | The creator makes the current and the next key pairs and keeps the next public and private keys secret | MUST | controller | partial | `api` operation `key` gives a key and its digest from a seed; making and keeping the seed is the caller's | K10 |
| Inception event pre-rotation | The inception is signed to its threshold and verified against the keys it lists | MUST | both | done | `keripy_logs.rs a_single_key_log_of_inception_rotation_and_interaction_is_accepted` | - |
| Inception event pre-rotation | A log has one inception; every later establishment event is a rotation | MUST | both | done | `src/kel.rs` `validate` refuses a second inception | - |
| Inception event pre-rotation | Where `i` is a digest, `d` and `i` are the same value under the same code, computed with both filled with `#` | MUST | both | done | `keripy_events.rs inception_events_match_byte_for_byte`; `src/kel.rs` `inception_state` | - |
| Inception event pre-rotation | Where `i` is not a digest, `i` keeps its value and `d` alone is computed | MUST | both | done | `keripy_events.rs inception_events_match_byte_for_byte` | - |
| Rotation using pre-rotation | The new key list includes keys from the prior next list that meet the prior next threshold, shown as keys and no longer as digests | MUST | both | done | `rules.rs a_rotation_to_a_key_that_was_not_committed_to_is_refused` | - |
| Rotation using pre-rotation | The rotation is signed to both the new current threshold and the prior next threshold | MUST | both | done | `rules.rs a_rotation_may_reveal_only_some_committed_keys_and_names_their_places` | - |
| Fractionally weighted threshold | A list of clauses of rational weights, one weight per key in key order; every clause is met; a clause is met when signed weights sum to one or more, exactly | MUST | both | done | `codes.rs thresholds_read_write_and_count_exactly`; `keripy_logs.rs a_log_with_weighted_thresholds_is_accepted_through_three_rotations` | - |
| Fractionally weighted threshold | A weight may itself be a weighted list of weights, one layer deep | MAY | both | done | `k5.rs a_weight_may_stand_over_a_list_of_weights` (the specification's example) and `k5.rs a_log_under_a_nested_threshold_counts_a_group_as_one_weight`; a second layer is refused | - |
| General Pre-rotation | Partial rotation: some pre-rotated keys are revealed and others are held back | MAY | both | done | `rules.rs a_rotation_may_reveal_only_some_committed_keys_and_names_their_places` | - |
| General Pre-rotation | Augmented rotation: the new key list adds keys that were never pre-rotated | MAY | both | done | `k5.rs rotations_may_add_keys_hold_keys_back_and_keep_keys_that_only_rotate` | - |
| General Pre-rotation | Where the two key lists differ, in content or in order, the validator checks each threshold against its own list | MUST | validator | done | `rules.rs a_rotation_may_reveal_only_some_committed_keys_and_names_their_places` | - |
| Reserve Rotation | A pre-rotated key held back may be committed to again and used in a later rotation | MAY | controller | done | `k5.rs rotations_may_add_keys_hold_keys_back_and_keep_keys_that_only_rotate` | - |
| Custodial Rotation | Rotation keys may sit in the key list with weight 0: rotation authority and no signing authority | MAY | both | done | `k5.rs rotations_may_add_keys_hold_keys_back_and_keep_keys_that_only_rotate` | - |
| Surprise Quantum Attack Recovery | In a recovery rotation of this kind the new signing keys are post-quantum safe | MUST | controller | missing | Ed25519 only | K3 |
| Cooperative Delegation | A validator is given, or finds, the delegating seal in the delegator's log before it accepts a delegated event | MUST | validator | done | `keripy_logs.rs a_delegated_identifier_is_accepted_only_after_its_delegator_anchors_it` | - |
| Cooperative Delegation | A delegated identifier is the digest of its inception, which names the delegator | MUST | both | done | `src/kel.rs` `inception_state`; `keripy_events.rs rotation_interaction_receipt_and_delegated_events_match` | - |
| Cooperative Delegation | One delegating event may hold several delegation seals | MAY | both | done | `src/kel.rs` `Kel::anchor_of` reads every seal in the list | - |
| Cooperative Delegation | A delegated identifier's establishment events are a delegated inception and delegated rotations, each needing the delegator's event to be verified | MUST | validator | done | `src/kel.rs` `rotation_state` and `validate` (the delegator's log must be held) | - |
| Dead-Attacks | The controller spreads each event widely enough that a validator cannot be cut off from the original | MUST | controller | missing | No network code and no dissemination policy | K8 |
| Dead-Attacks | A copy of the original history protects a validator from a later compromise of old keys: the forged version shows as duplicity | definition | validator | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork` | - |
| Dead-Attacks | A controller may replay a validator's own signed receipt to it to recover it from a deletion attack | MAY | controller | done | `k5.rs a_validator_whose_keys_rotate_endorses_an_event_under_the_keys_it_held`: the log keeps each endorsement beside its event and writes it out again, and a log that takes the event in checks it | - |
| Live-Attacks | Control lost to a compromised signing key is recovered by a recovery rotation | definition | both | done | `rules.rs a_rotation_supersedes_interactions_and_recovers_the_log` | - |
| Delegated Event Live-attacks | A compromised delegated rotation is recovered by a superseding delegated rotation that the delegator anchors | definition | both | done | `k5.rs a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation` | - |

## Annex A

| § | requirement | level | binds | status | evidence | row |
|---|---|---|---|---|---|---|
| Cryptographic strength | A seed or key has about 128 bits of entropy, and later operations keep that strength | MUST | controller | partial | 32-byte seeds, Ed25519, Blake3-256; the entropy of a seed is the caller's | K10 |
| Post-Quantum Security | The controller can always reproduce or recover the private keys of its pre-rotated keys | MUST | controller | missing | No key keeping | K10 |
| KERI Security Properties | The chance of later compromise of old signing keys is mitigated | SHOULD | controller | partial | Rotation and fork detection are built, and a rotation may change algorithm (`k3.rs a_log_runs_on_ecdsa_keys_and_other_digests`); none of the algorithms is post-quantum | K3 |
| Verifier | A verifier establishes which keys controlled the identifier when the event was issued: the inception, and for a transferable identifier every rotation up to the event | MUST | validator | done | `keripy_logs.rs a_single_key_log_of_inception_rotation_and_interaction_is_accepted`; `rules.rs after_a_rotation_the_old_key_signs_nothing` | - |
| Verifier | Structure is verified: the event's digest, the fields that appear, the prior digest | definition | validator | done | `keripy_events.rs an_event_whose_bytes_changed_is_refused` for the digest and prior digest; `k1.rs an_event_with_a_field_added_missing_or_out_of_place_is_refused` and `k5.rs a_delegated_inception_and_an_interaction_are_held_to_their_fields` for the fields | - |
| Validator | A validator verifies first, then applies witnessing and delegation rules, then accepts the event into the log | MUST | validator | done | `src/kel.rs` `Log::validate`; `rules.rs an_event_needs_receipts_from_enough_of_its_witnesses` | - |
| Duplicity | A duplicitous event is a verified, different version of the event at one sequence number | definition | validator | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork` | - |
| Duplicity | A validator does not trust where there is evidence of duplicity | SHOULD | validator | done | `rules.rs a_credential_of_an_issuer_whose_log_forks_does_not_verify` | - |
| Event Types and Classes | Establishment events are `icp rot dip drt`; the non-establishment event is `ixn`; `dip` and `drt` are delegated establishment events | definition | both | done | `src/kel.rs` `validate`, `last_establishment` | - |
| Validator Roles and Event Locality | A controller accepts its own events into its own copy of its log: it is a validator of its own identifier | MUST | controller | done | `k5.rs a_validator_takes_the_events_it_has_a_part_in_from_a_local_source_only`: `Log::own` names the identifier and `Log::process_local` takes its events in. Signing them is the caller's until K10 | - |
| Validator Roles and Event Locality | An event is local (from a protected source) or remote; a validator assumes a remote event may be malicious | MUST | validator | done | `k5.rs a_validator_takes_the_events_it_has_a_part_in_from_a_local_source_only`: a controller, a witness and a delegator each hold a remote event for their own identifier (`Escrow::Misfit`) until it comes from a local source; a witness takes a local event before any receipt exists | - |
| Validation Rules | A controller signs and accepts a local event and sends it, signed, to its witnesses; it does neither for a remote event | SHOULD | controller | missing | No locality and no sending | K8 |
| Validation Rules | A witness verifies the controller's signatures before it signs and accepts a local event | MUST | witness | missing | No witness role | K8 |
| Validation Rules | A witness then makes a receipt and may pass the event on; it does not sign, accept or pass on a remote event | SHOULD | witness | missing | No witness role | K8 |
| Validation Rules | A delegate sends a local delegated event to its witnesses and, with their signatures, to its delegator; it does neither for a remote event | SHOULD | controller | missing | No locality and no sending | K8 |
| Validation Rules | A delegator verifies the delegate's signatures and witness signatures before it accepts a local delegated event | MUST | controller | missing | No delegator-side approval step | K8 |
| Validation Rules | A delegator does not approve a remote delegated event, and does not approve by default a rotation that changes the witness pool by its prior threshold or more | SHOULD | controller | missing | No delegator-side approval step | K8 |
| Validation Rules | Any other validator verifies controller signatures, witness signatures and the delegator's seal before it accepts an event, local or remote | MUST | validator | done | `rules.rs an_event_needs_receipts_from_enough_of_its_witnesses`; `keripy_logs.rs a_delegated_identifier_is_accepted_only_after_its_delegator_anchors_it` | - |
| Validation Rules | A validator verifies the witness signatures or delegator seals on a receipt before it attaches them to its copy of the event | MUST | validator | done | `k5.rs receipts_wait_for_their_event_and_an_event_waits_for_its_receipts` and `k5.rs a_delegated_event_waits_for_its_delegators_seal`: one that does not verify is refused and nothing is attached | - |
| First Seen Policy | The version of an event first accepted at a sequence number is first seen, and is never unseen | definition | validator | done | `rules.rs two_valid_events_at_one_sequence_number_are_a_fork` | - |
| First Seen Policy | Each accepted event gets a first-seen number, rising by one, stored beside it and apart from its sequence number | definition | validator | done | `k5.rs each_accepted_event_has_a_first_seen_number_and_the_log_replays_in_that_order` (`Kel::first_seen`) | - |
| Superseding Recovery | Superseded events stay in the log as a disputed branch and can be replayed in the order they were first seen | definition | validator | done | `k5.rs each_accepted_event_has_a_first_seen_number_and_the_log_replays_in_that_order`: `Kel::replay`, and `Kel::replay_messages` with the first-seen couple (`-E`, `-O`) | - |
| Superseding Recovery | An event that the rules do not allow to supersede is never first seen | MUST | validator | done | `src/kel.rs` `Log::process`: it is refused, or held in `forks` as evidence and not in the log | - |
| Superseding Rules A0 | A rotation may supersede an interaction at its sequence number, when no rotation comes at or after that number | MAY | validator | done | `rules.rs a_rotation_supersedes_interactions_and_recovers_the_log` | - |
| Superseding Rules A1 | A rotation that is not delegated does not supersede a rotation | MUST | validator | done | `src/kel.rs` `Log::process`: the second rotation is recorded as a fork | - |
| Superseding Rules A2 | An interaction supersedes nothing | MUST | validator | done | `src/kel.rs` `Log::process` ("supersedes an interaction"); `rules.rs two_valid_events_at_one_sequence_number_are_a_fork` | - |
| Superseding Rules B | A delegated rotation may supersede the latest-seen delegated rotation at its sequence number, and no earlier one | MAY | validator | done | `k5.rs a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation`: after another rotation follows, a third version is a fork | - |
| Superseding Rules B1 | It may when its delegating event has a higher sequence number in the delegator's log | MAY | validator | done | `k5.rs a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation` | - |
| Superseding Rules B2 | It may when both are delegated by one event and its seal comes later in that event's seal list | MAY | validator | done | `k5.rs of_two_rotations_one_event_delegates_the_later_seal_holds` | - |
| Superseding Rules B3 | It may when its delegating event is a rotation that superseded the interaction that delegated the other | MAY | validator | done | `k5.rs recovery_reaches_down_from_the_log_where_a_rule_is_met` | - |
| Superseding Rules C | Otherwise rules A and B are applied to the delegating events, up through each delegator, to a root that is not delegated | MUST | validator | done | `k5.rs recovery_reaches_down_from_the_log_where_a_rule_is_met`: through three logs. Each log applies the rules to its own events, so a delegation whose event its delegator's log superseded gives way to one that log still holds (`src/kel.rs` `later`) | - |
| Superseding Rules C1 | If no rule is met at the root, the superseding rotation is discarded | MUST | validator | done | `k5.rs of_two_rotations_one_event_delegates_the_later_seal_holds`: it is kept out of the log and held as evidence of a fork | - |
| KAWA Witness Designation | The inception names the witnesses and their tally; a rotation may prune, graft and set a new tally | definition | controller | done | `rules.rs a_rotation_changes_the_witnesses_and_the_new_ones_receipt_it` | - |
| KAWA Witnessing Policy | A witness verifies signatures, content and consistency; it signs, stores and acknowledges the first version it sees and discards every other | definition | witness | missing | No witness role | K8 |
| KAWA Witnessing Policy | The exception: a witness accepts a rotation that supersedes by the recovery rules | definition | witness | missing | No witness role | K8 |
| KAWA Witnessing Policy | A witness's log is append-only; it adds verified receipts from other witnesses for the version it holds and discards receipts for another version | definition | witness | missing | No witness role | K8 |
| KAWA Witnessing Policy | A juror beside a witness may keep a log of duplicitous events and receipts | MAY | watcher | partial | `Kel.forks` keeps duplicitous events; not receipts | new |
| KAWA Witnessing Policy | The controller may spread receipts round-robin, at most two passes over the witnesses, or by gossip | MAY | controller | missing | No network code | K8 |
| KAWA Immunity | A controller may choose a tally M for N witnesses that allows at most one sufficient agreement with F faulty witnesses | MAY | controller | missing | `src/kel.rs` `witness_terms` checks only that 1 <= M <= N. This revision states no formula for M | K8 |
| KAWA Security Properties | Validation gives the validator a means to protect itself from a dishonest controller; it may set its own sufficient tally | MUST | validator | partial | The event's own `bt` is enforced; a validator cannot ask for more | K8 |
| KAWA Security Properties | Where controller and witnesses collude, protection comes from duplicity detection across observers the validator controls | MUST | validator | partial | Forks are detected inside one `Log`; nothing compares logs from several observers | new |
| Working Examples Setup | The examples are made by keripy's `tests/spec/keri` with protocol version 2.0 | definition | both | partial | `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes`: the key event and receipt examples are reproduced byte for byte, in JSON and in the native form. The routed message examples are not | K7 |
| Native CESR Encodings | A message body may be native CESR: the top-level field values in the type's fixed order, with no labels | MUST | both | partial | `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes`: the five key events and the receipt. The routed messages are not written natively | K7 |
| Native CESR Encodings | The version, date-time, threshold and route fields each have a compact CESR form | MUST | both | partial | `k4.rs numbers_and_thresholds_take_their_native_forms`: the version and the threshold. The date-time and the route belong to the routed messages | K7 |
| OOBI | An introduction pairs a URL with an identifier; it is not trusted, and whatever its endpoint returns is verified | MUST | validator | missing | None is built | K7 |
| OOBI | Data named by its SAID may be fetched (`sad:` scheme) and is verified by computing the SAID again | definition | validator | partial | `api.rs a_map_gets_its_own_digest_under_the_label_asked_for` computes it; no `sad:` reference is read | K7 |
| Basic OOBI | Forms: a pair, a URL with the identifier in its path and role and name hints in its query, a well-known path, a path with controller, role and endpoint identifiers | MAY | both | missing | None is built | K7 |
| Multi-OOBI | One introduction may give several URLs | MAY | both | missing | None is built | K7 |
| KERI Reply Messages as OOBIs | An unsigned `rpy` whose route starts with `/oobi` is an introduction, with `cid` and `urls`, or `eid`, `scheme` and `url` | definition | both | missing | None is built | K7 |
| Self (Blind) OOBI | A URL with no identifier introduces whatever the endpoint answers with | MAY | both | missing | None is built | K7 |
| OOBI Forwarding | The proof may be for another URL; a URL is an endpoint only once KERI has authenticated it | definition | validator | missing | None is built | K7 |
| OOBI with MFA | A recipient may require another out-of-band check before it accepts an introduction | MAY | validator | missing | None is built | K7 |
| JIT/NTK Discovery | A party verifies data before it passes it on, and can pass the proofs with it | MUST | both | missing | None is built | K7 |
| BADA Rules | Updates to a stored record are monotonic in the key state of the identifier that authorizes them | MUST | validator | missing | None is built | K7 |
| BADA Rules | A signed update references the key state that signed it, unless its identifier is non-transferable | MUST | controller | missing | None is built | K7 |
| KEL Anchored Updates | Accept an anchored update when there is no prior record, or when its anchor is later in the log than the prior's | MUST | validator | missing | None is built for KERI records | K7 |
| Signed Updates | Accept when the signature verifies and there is no prior record; or its key state is later than the prior's; or the key state is the same and its date-time is later | MUST | validator | missing | None is built | K7 |
| Security Issues | To detect a replay of stale data, a copy of its digest or signature is kept | MUST | validator | missing | No stored records | K7 |
| RUN off the CRUD | Each peer is the source of truth for its own records and makes their identifiers | MUST | controller | missing | None is built | K7 |
| RUN off the CRUD | A peer never deletes the latest version of a record; a record is nullified, by a null value or a flag | MUST | validator | missing | No stored records | K7 |
| OKEA | A controller authorizes an endpoint provider in a role by a signed `rpy` at `/end/role/add`, and withdraws it at `/end/role/cut`, with `cid`, `role`, `eid` | definition | both | missing | None is built | K7 |
| OKEA | An endpoint provider authorizes its URL by a signed `rpy` at `/loc/scheme`, with `eid`, `scheme`, `url`; an empty `url` nullifies it | definition | both | missing | None is built | K7 |
| OKEA | A witness or registrar named in the log needs no role authorization, and still needs a signed `/loc/scheme` for its URL | definition | validator | missing | None is built | K7 |
| OKEA | A role that the key state does not name is authorized by a signed reply | MUST | validator | missing | None is built | K7 |
| OKEA | The key state or the log may be returned as proof for a witness introduced by an OOBI | definition | validator | missing | No key state record is defined as data | K7 |

## Totals

210 rows.

| status | rows |
|---|---|
| done | 128 |
| partial | 22 |
| missing | 60 |
| out of scope | 0 |

Nothing is out of scope: this specification does not define did:webs, did:keri, the KERIA/Signify agent interface or the Trust Spanning Protocol.

By roadmap row, for the 82 rows that are partial or missing: K7 41, K8 14, `new` 12, K10 6, K2 5, K3 3, K6 1.

## What the roadmap missed or misordered

**In the specification, in no row.**

1. **Three more message types.** Row K6 names query, reply and exchange. The specification also defines prod (`pro`), bare (`bar`) and exchange transaction inception (`xip`), and gives exchange messages `x` and `p` fields that chain a transaction. K6 should name all six.
2. **Seals other than the event seal.** The digest seal, Merkle root seal, source event seal as a map, latest establishment event seal and typed seal are in no row. The table assigns them to K3; the Merkle root seal (with inclusion proofs) is marked `new`.
3. **Ledger registrar backers for a key event log.** The `RB` and `NRB` traits, the registrar backer seal (`bi`, `d`) and the registrar's metadata in a `bar` message make a log backed by a ledger in place of witnesses. K3 says "every configuration trait", but these traits need the seal and a registrar's anchoring; K4 is about credential registries, which is a different thing. Marked `new`.
4. **Nested weighted thresholds.** A weight may be a weighted list of weights. No row names it; assigned to K3.
5. **Witnesses must be non-transferable.** The crate accepts a witness with a transferable key code. Fixed in the first row of fixes: an inception or rotation that names a witness with a key that can rotate is refused.
6. **Field order and field set on received events.** The specification forbids any extra top-level field and fixes the order. Fixed in the first row of fixes: an event the crate reads is held to the field set and order of its type. Seals and attachments are not yet held to theirs.
7. **Sequence numbers to 2^128 - 1.** The crate holds 64 bits. Assigned to K3.
8. **Local and remote events, and the per-role rules** (controller, witness, delegate, delegator), including the delegator's rule not to approve by default a rotation that replaces too much of the witness pool. K7 covers the witness as a state machine; the delegator's approval step and event locality are in no row. Locality is assigned to K3 and the role rules to K7.
9. **Watchers, jurors and judges.** The gap list in `ROADMAP.md` names them and no row builds them. The specification's requirements here are light (`MAY`, plus the `MUST` that a validator can protect itself by comparing what observers hold). Marked `new`.
10. **Autonomic namespaces.** Taking the identifier prefix out of a longer namespaced identifier. Small; marked `new`.

**In a row, and not in this revision of the specification.** These need another source (keripy, or another Trust over IP document) named before the row opens.

11. **Key state notices (K6).** This revision defines no key state notice message and no key state record. It says only that "the Key State or KEL" may be returned as proof.
12. **Escrows (K3).** The specification asks for two only: an event with some signatures but too few (`SHOULD`), and a receipt for an event not yet seen (`MAY`). Escrows for out-of-order events and for events waiting on a delegator are practice in keripy, not requirements here.
13. **Multi-signature group coordination (K7)** is not in this specification. The witness agreement section is descriptive, makes KAWA a `MAY`, and gives no formula for the tally, although the backer threshold section says it does.
14. **Query routes.** No route for fetching a log, a key state or a mailbox is defined; only `/oobi...`, `/end/role/add`, `/end/role/cut` and `/loc/scheme` appear, in examples.

**Order.**

15. **K6 depends on the version 2 formats, which are K8.** `pro`, `bar` and `xip` exist only in version 2, and the field lists for `qry`, `rpy` and `exn` given here are the version 2 ones. Either the version 2 version string and message shapes move ahead of K6, or K6 builds the keripy version 1 shapes and K8 rebuilds them.
16. **Processing of receipt messages should lead K3**, and K7 depends on it. Since the first row of fixes a `rct` message is read and its witness receipts are added to the event it names; a receipt for an event not yet held is refused, not kept. Witness agreement, validator receipts and delegator receipts all rest on it.
17. **The first-seen number should come before escrows and delegated recovery inside K3**: replay order and the "latest-seen delegated rotation" rule (B) both need it.
18. **The rotation's `c` field arrives with K8**, so "every configuration trait" in K3 can be finished for inception-only traits only; `RB` and `NRB` in a rotation wait for K8.

**Inconsistencies in the specification itself**, to settle against keripy before the rows that touch them:

- The body gives `drt` no `di` field; the native CESR annex lists `di` at the end of `drt`.
- The field lists for `qry`, `rpy`, `pro` and `bar` have no `i`; every example of them has an `i` after `d`.
- The body gives `xip` a `u` field; the native CESR annex's field list for `xip` leaves it out.
- The backer add list is described as skipping identifiers already present; keripy version 1, and this crate, refuse them.
