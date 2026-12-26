# did:webs conformance table

How `openkeri-webs` stands against the `did:webs` specification, one row per requirement. Row K28 of
`ROADMAP.md` builds the method in four stages, and this table is of all four.

## What was read

| item | value |
|---|---|
| Title | did:webs DID Method Specification |
| Publisher | Trust over IP, KERI Suite Working Group |
| Revision string on the page | "Specification Status: v0.10.3" (a draft) |
| Source read | `spec/body.md`, `spec/header.md` and the terms of `trustoverip/kswg-did-method-webs-specification`, commit `2d84ef2b`, 11 August 2026 |
| Read in full | All sections of the body, with each example |
| Reference implementation read | `GLEIF-IT/did-webs-resolver`, commit `0d4f2fda`, version 0.3.7, over keripy 1.2 |

### Not read

- DID Core and the DIF list of DID parameters, which the specification cites. Rows that depend on them
  are marked, and the stage that builds each reads its document first. Of DID Resolution (W3C, Candidate
  Recommendation Draft of 30 November 2026) the sections on the resolution function, its metadata, its
  errors and the HTTPS binding were read for stage 2.
- The KERI, CESR and ACDC specifications are covered by the sibling tables `keri.md`, `cesr.md` and
  `acdc.md`.
- No requirement in this table was filled in from memory.

### Columns

- `§` is the heading in the specification (it has no section numbers).
- `level`: MUST, SHOULD, MAY as the text states it; `definition` where the text defines a shape without a
  keyword.
- `binds`: controller (who creates and publishes), resolver, host (the web server), or all.
- `status`: `done`; `partial`, with what is lacking; `missing`; `not owed`,
  where the requirement binds a party that is not this crate and nothing can be tested here.
- `evidence`: `DI` is `openkeri-webs/tests/did.rs`, `DO` is `tests/document.rs`, `TR` is
  `tests/transform.rs`, `PR` is `tests/properties.rs`, `AL` is `tests/aliases.rs`, `RE` is
  `tests/resolve.rs`. `NE` is `openkeri-webs-net/tests/net.rs` and `CL` is
  `openkeri-cli/tests/webs.rs`.
- Stage 2 is the designated aliases credential, the `keri.cesr` stream and resolving from bytes. Stage 3
  is fetching and serving over HTTPS, the commands of the CLI and the exchange with the reference
  implementation. Stage 4 is the delegator's service by rule, other key formats, following a
  redirect to another location, the streams of other locations and watchers.

### Count

| requirements | done | partial | missing | not owed |
|---|---|---|---|---|
| 154 | 144 | 2 | 0 | 8 |

## The identifier

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Method Name | A DID of the method begins with `did:webs:` | MUST | all | done | `DI::the_method_name_is_webs_in_lower_case` |
| Method Name | The prefix is in lower case | MUST | all | done | the same test: `DID:WEBS:`, `did:Webs:` refused |
| Method Name | The rest is the case-sensitive method-specific identifier | MUST | all | done | `DI::either_spelling_of_the_colon_before_a_port_is_read_and_kept`; `PR::a_text_that_is_read_is_written_back` |
| Method-Specific Identifier | The identifier has two parts, a host with an optional path, and a KERI AID | MUST | all | done | `DI::an_identifier_without_a_host_or_without_a_keri_identifier_is_refused` |
| Method-Specific Identifier | The ABNF of a `did:webs` DID | MUST | all | done | `DI`, every test; `PR::every_identifier_of_the_grammar_is_read` |
| Method-Specific Identifier | Use a mature URI and host parsing library | SHOULD | all | partial | The host is read by this crate's own rules, held to RFC 1035 lengths and RFC 1123 labels. No IPv6 literal and no international name is read: the ABNF has neither |
| Method-Specific Identifier | The AID is a whole SAID primitive of the CESR code tables | MUST | all | done | `DI::the_last_part_is_a_digest_of_256_or_512_bits`: the specification's own `Ew-o5d…` is refused |
| Method-Specific Identifier | A host that is a domain name keeps the rules of RFC 1035, RFC 1123 and RFC 2181 | MUST | all | done | `DI::a_host_is_held_to_the_grammar_and_to_the_rules_for_a_host_name` |
| Method-Specific Identifier | The host conforms to the `host` production of RFC 3986 | MUST | all | done | the same test |
| Method-Specific Identifier | A port may be included, with its colon percent encoded | MAY, MUST | all | done | `DI::a_port_is_one_to_five_digits_and_at_most_65535`: a plain colon before a port is refused |
| Method-Specific Identifier | Directories may be included, delimited by colons; a segment has no `/` | MAY, MUST NOT | all | done | `DI::a_path_segment_is_held_to_the_grammar` |
| Method-Specific Identifier | The AID is derived from the inception event of a KERI identifier | MUST | controller | done | `DO::a_log_that_is_not_held_has_no_document`: a document is derived only from a log openkeri verified, whose identifier is the digest of its inception |

## The two files

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Target System(s) | Data is read from the web server at the host of the identifier | MUST | resolver | done | `NE::an_identifier_is_resolved_over_https` |
| Target System(s) | The DID resolves to a DID document with a simple HTTPS GET | MUST | resolver | done | `NE::an_identifier_is_resolved_over_https`; `NE::what_is_no_did_webs_is_refused_before_any_request`: one GET for each file |
| Target System(s) | Each `did:webs` with the same AID returns the same document, but for the identifiers in it | SHOULD | controller | done | `DO::the_designated_aliases_example_of_the_specification`: the document of each alias differs only in `id`, `controller` and `alsoKnownAs` |
| Target System(s) | The URL of the document: `https://`, colons to slashes, the port's colon restored, `/did.json` appended | MUST | all | done | `DI::the_sample_identifiers_of_the_specification_give_its_urls`; `PR::every_identifier_of_the_grammar_is_read` |
| Target System(s) | A GET on that URL returns the DID document | MUST | host | done | `NE::a_site_answers_a_get_for_a_file_it_holds_and_nothing_else` |
| Target System(s) | The URL of the stream: `/keri.cesr` in place of `/did.json` | MUST | all | done | the same two tests |
| Target System(s) | A GET on that URL returns the KERI event stream of the AID | MUST | host | done | the same test |
| Target System(s) | The stream is CESR, has the media type `application/cesr`, and its events are verifiable | MUST | host, resolver | done | `NE::an_answer_that_is_not_the_file_is_refused`: a stream of another media type is refused; `RE::a_stream_that_does_not_verify_fails` |
| Target System(s) | The `did:web` form is the same identifier without the `s` | MUST | all | done | `DI::an_identifier_is_a_host_a_port_a_path_and_a_keri_identifier`; `PR::every_identifier_of_the_grammar_is_read` |

## One identifier at several addresses

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| AID controlled identifiers | Addresses may differ in how soon they show the current state | MAY | host | not owed | - |
| AID controlled identifiers | Versions of the document and the stream may be at different locations | MAY | controller | not owed | - |
| AID controlled identifiers | Of two streams of one AID, the smaller is a prefix of the larger | MUST | resolver | done | `RE::two_streams_of_one_identifier_must_agree`: `resolve_with` holds the stream to each other stream of the identifier it is given. `NE::the_streams_of_the_other_locations_of_an_identifier_must_agree`: the resolver fetches the stream of each `equivalentId` |
| AID controlled identifiers | Streams that diverge make both streams and both DIDs invalid | MUST | resolver | done | The same two tests: the resolution fails at either address. `RE::a_fork_in_the_log_fails`: a fork inside one stream |
| AID controlled identifiers | Verification provides ways to detect a fork, such as witnesses and watchers | SHOULD | resolver | done | `RE::a_witnessed_log_needs_its_receipts`: an event needs its witnesses. `RE::a_watchers_notice_of_another_history_is_a_fork`, `NE::a_watchers_notice_is_held_to_the_stream`: a key state notice from a watcher is held to the stream. The caller asks its watchers |
| Handling Web Redirection | A DID may stay stable while its address moves | MAY | controller | not owed | - |
| Handling Web Redirection | The AID does not change | MUST NOT | controller | done | `DO::an_alias_of_another_identifier_or_another_method_is_refused` |
| Handling Web Redirection | The same stream verifies the document at each address | MUST | resolver | done | `RE::two_designations_are_one_list_and_a_revoked_one_leaves_it`: one stream resolves both addresses |
| Handling Web Redirection | A resolver may redirect to an `equivalentId` | MAY | resolver | done | `NE::an_identifier_that_moved_is_followed_to_its_new_location`: a redirect from the `did.json` of one location to that of another location of the same KERI identifier is followed, at most three times, and the result names the new identifier |
| Handling Web Redirection | After a move, `id` is the new location | MUST | controller | done | `DO::the_designated_aliases_example_of_the_specification`: `id` is the DID asked for |
| Handling Web Redirection | An `equivalentId` of the old location remains | SHOULD | controller | done | the same test: each other designated `did:webs` is in `equivalentId` |
| Handling Web Redirection | The controller may use web redirects | MAY | controller | done | `Site::redirect` answers the two files of the old location with a redirect to those of the new: `NE::an_identifier_that_moved_is_followed_to_its_new_location` |

## Create, read, update, deactivate

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Create | Choose the web URL, and create an AID as its last element | MUST | controller | done | `Did::new`; `DI::an_identifier_is_a_host_a_port_a_path_and_a_keri_identifier` |
| Create | Authorize the full `did:webs` as a designated alias ACDC anchored to the AID | MUST | controller | done | `aliases::designate`; `AL::only_an_issued_designation_of_the_identifier_counts` |
| Create | A `did:web` form may be authorized the same way | MAY | controller | done | `RE::what_is_published_resolves_to_the_derived_document` |
| Create | Add the KERI events that the document is derived from | MUST | controller | done | openkeri: `event::incept`, `Log` |
| Create | Derive the document from the stream | MUST | controller | done | `DO::the_document_of_one_key` |
| Create | Transform the derived document to the `did:web` document | MUST | controller | done | `TR::the_did_web_example_of_the_specification` |
| Create | Make `did.json` and `keri.cesr` available at the URL | MUST | controller | done | `Site::publish`, and `openkeri did webs publish`: `CL::an_identifier_is_designated_published_and_resolved` |
| Read (Resolve) | A failed step returns no document, and an `error` in `didResolutionMetadata` | MUST | resolver | done | `RE`, the `fails` helper of every refusal: no document, no document metadata, and the error object |
| Read (Resolve) | A DID that is not a valid `did:webs` fails | MUST | resolver | done | `RE::a_text_that_is_not_a_did_webs_fails_as_did_resolution_names_it` |
| Read (Resolve) | A file that cannot be fetched, or has no body, fails | MUST | resolver | done | `NE::an_answer_that_is_not_the_file_is_refused`; `NE::a_host_that_is_not_trusted_or_not_https_is_not_asked` |
| Read (Resolve) | `did.json` is a `did:web` document that can be transformed | MUST | resolver | done | `TR::a_document_the_transformation_cannot_be_applied_to_is_refused` |
| Read (Resolve) | `keri.cesr` is a CESR stream, and a failed verification fails | MUST | resolver | done | `RE::a_stream_that_does_not_verify_fails`; `RE::a_witnessed_log_needs_its_receipts`; `RE::every_message_of_the_stream_is_needed` |
| Read (Resolve) | A fork or a divergence in the stream fails | MUST | resolver | done | `RE::a_fork_in_the_log_fails` |
| Read (Resolve) | A `versionId` that is not in the stream fails; events up to it are used | MUST | resolver | done | `RE::a_version_is_the_document_as_it_stood_at_that_event`; `RE::a_version_before_a_revocation_has_the_aliases_of_then` |
| Read (Resolve) | The DID is a designated alias, and so is its `did:web` form | MUST | resolver | done | `RE::an_identifier_that_is_not_a_designated_alias_does_not_resolve`; `RE::a_revoked_designation_designates_nothing` |
| Read (Resolve) | A transformation that cannot be applied fails | MUST | resolver | done | `TR::a_document_the_transformation_cannot_be_applied_to_is_refused`; `RE::a_document_that_is_not_the_one_the_stream_gives_fails` |
| Read (Resolve) | The derived document equals the transformed one, or resolution fails | MUST | resolver | done | `RE::a_document_that_is_not_the_one_the_stream_gives_fails`; `PR::no_changed_file_resolves_to_another_document` |
| Read (Resolve) | A KERI-aware application may use the stream for more | MAY | resolver | not owed | - |
| Update | The identifier string does not change | MUST NOT | controller | done | `Did` has no way to change a part |
| Update | A change is reflected by deriving again and publishing again | MUST | controller | done | `CL::an_identifier_is_designated_published_and_resolved`: published again after a rotation |
| Key rotation update | A transferable AID updates its keys by KERI rotation | MUST | controller | done | openkeri: `event::rotate` |
| Key rotation update | A rotation changes the keys in the document and the `versionId` | MUST | controller | done | `DO::a_version_is_the_document_at_that_sequence_number` |
| Designated alias update | Aliases change by revoking or issuing designated aliases ACDCs | MUST | controller | done | `RE::two_designations_are_one_list_and_a_revoked_one_leaves_it` |
| Designated alias update | The document is derived and published again | MUST | controller | done | `CL::an_identifier_is_designated_published_and_resolved`: published again after a second alias and after a revocation |
| Service endpoint update | Endpoints change by adding KERI records | MUST | controller | done | `DO::a_mailbox_and_an_agent_are_services_once_authorized_and_located`: a cut removes the service |
| Service endpoint update | The document is derived and published again | MUST | controller | done | `CL::a_witnessed_identifier_is_published_with_its_witness`: the services come from the replies held when `publish` runs |
| Deactivate | The controller rotates to no next keys | MUST | controller | done | `DO::an_identifier_with_no_next_keys_is_deactivated` |
| Deactivate | The controller publishes the final state | MUST | controller | done | `RE::a_deactivated_identifier_is_published_in_its_final_state` |
| Deactivate | The controller does not remove the files so as to deactivate | MUST NOT | controller | not owed | - |

## The document

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| DID documents | The document is derived from the key state and the stream, reading the KEL and the anchored TELs | MUST | all | done | `RE::what_is_published_resolves_to_the_derived_document`: the KEL, the replies and the registry of the designated aliases |
| DID documents | The document is pure JSON | MUST | all | done | `document` returns a `serde_json::Value` |
| DID documents | Hashes, keys and signatures are CESR in the stream | MUST | all | done | openkeri |
| DID Subject | `id` is the DID | MUST | all | done | `DO::the_document_of_one_key` |
| DID Subject | The `i` of the key state is the AID in the DID | MUST | all | done | `DO::a_key_state_of_another_identifier_or_a_key_that_is_no_key_is_refused` |
| DID Controller | `controller` is one string, the `id` | MUST | all | done | `DO::the_document_of_one_key`; `TR::a_document_the_transformation_cannot_be_applied_to_is_refused` |
| Also Known As | `alsoKnownAs` may have any DID with the same AID | MAY | controller | done | `DO::an_alias_of_another_identifier_or_another_method_is_refused` |
| Also Known As | An alias is in the document only while a designated aliases ACDC with it is in the stream | MUST | all | done | `RE::a_revoked_designation_designates_nothing` |
| Also Known As | The `did:webs` document may have its `did:web` form as an alias, if designated | MAY | controller | done | `DO::the_designated_aliases_example_of_the_specification` |
| Also Known As | The `did:web` document has the `did:webs` form as an alias, and it is designated | MUST | all | done | `TR::a_derived_document_goes_to_did_web_and_back`; `TR::a_document_the_transformation_cannot_be_applied_to_is_refused` |
| Also Known As | The stream has at least one designated aliases ACDC with the host and path | MUST | all | done | `RE::an_identifier_that_is_not_a_designated_alias_does_not_resolve` |
| Also Known As | The document has `did:keri:<AID>` as an alias | MUST | all | done | `DO::the_document_of_one_key` |
| Also Known As | One AID may have several `did:webs` DIDs | MAY | controller | done | `DO::the_designated_aliases_example_of_the_specification` |
| Also Known As | Each `did:webs` is listed in the designated aliases attestation | MUST | controller | done | `DO::an_identifier_that_is_not_a_designated_alias_has_no_document` |
| Also Known As | Each AID controlled identifier has an entry in `alsoKnownAs` | MUST | all | done | `DO::the_designated_aliases_example_of_the_specification` |
| Verification Methods | Each key of `k` has a verification method | MUST | all | done | `DO::the_threshold_example_of_the_specification` |
| Verification Methods | Its `type` is as the key's algorithm requires | MUST | all | done | `DO::the_ed25519_example_of_the_specification`; `DO::a_key_on_a_curve_is_its_two_coordinates` |
| Verification Methods | Its `id` is the relative DID URL `#<key>` | MUST | all | done | the same tests |
| Verification Methods | Its `controller` is the `id` of the document | MUST | all | done | the same tests |
| Ed25519 | A `JsonWebKey` with `publicKeyJwk` from the key's bytes | MUST | all | done | `DO::the_ed25519_example_of_the_specification`, byte for byte |
| Secp256k1 | A `JsonWebKey` with `publicKeyJwk` from the key's bytes | MUST | all | done | `DO::a_key_on_a_curve_is_its_two_coordinates`; `DO::the_secp256k1_example_key_of_the_specification_is_not_on_the_curve` |
| Secp256r1 | A `JsonWebKey` with `publicKeyJwk` from the key's bytes | MUST | all | done | `DO::a_key_on_a_curve_is_its_two_coordinates`. `crv` is `P-256`, the registered name; the text's example has `secp256r1` |
| Thresholds | A threshold that is not 1 gives a `ConditionalProof2022` method | MUST | all | done | `DO::the_threshold_example_of_the_specification` |
| Thresholds | Its `id` is `#<AID>` and its `controller` the `id` of the document | MUST | all | done | the same test |
| Thresholds | A number above 1: `threshold` is the number, and `conditionThreshold` has each key's URL | MUST | all | done | the same test, byte for byte |
| Thresholds | Weights: `threshold` is the lowest common denominator, and `conditionWeightedThreshold` has a `condition` and a `weight` for each key | MUST | all | done | `DO::the_weighted_threshold_example_of_the_specification`, byte for byte; `PR::each_weight_over_the_threshold_is_the_weight_of_the_log` |
| Thresholds | A threshold of several clauses, or of nested weights | definition | all | not owed | The text has no rule. `DO::a_threshold_the_specification_has_no_rule_for_is_refused` |
| Verification Methods | Other formats may be returned through `transformKeys` | MAY | resolver | done | `CesrKey`: `DO::the_cesr_key_example_of_the_specification`. `Multikey` and `Ed25519VerificationKey2020`: `DO::a_key_of_each_algorithm_as_a_multikey`, `RE::the_keys_come_in_the_form_asked_for` |
| Verification Relationships | The document has `authentication` and `assertionMethod` | MUST | all | done | `DO::the_document_of_one_key` |
| Verification Relationships | With `kt` of 1, each key is in both | MUST | all | done | `DO::with_a_threshold_of_one_each_key_authenticates_and_asserts` |
| Verification Relationships | With a higher or weighted threshold, the conditional proof is in both | MUST | all | done | `DO::with_a_threshold_above_one_or_weights_the_conditional_proof_authenticates_and_asserts` |
| Verification Relationships | References are relative DID URLs | MUST | all | done | the same two tests |
| Service Endpoints | Service endpoints are supported, with the types KERI declares | MUST | all | done | `DO::a_witness_with_a_url_is_a_service`; `DO::a_mailbox_and_an_agent_are_services_once_authorized_and_located` |
| KERI Service Endpoints | Endpoints come from location schemes and endpoint role authorizations, as `rpy` messages | MUST | all | done | the same two tests: each record is a signed reply that openkeri verified |
| KERI Service Endpoints | Roles beyond `witness` are defined by those records | SHOULD | controller | done | `DO::a_mailbox_and_an_agent_are_services_once_authorized_and_located` |
| Service Endpoint Event Details | A witness, mailbox or agent with a location is in `service` | MUST | all | done | the same tests |
| Delegator Service Endpoint | A delegated AID has a service that names its delegator | MUST | all | done | `DO::a_delegated_identifier_without_an_introduction_to_its_delegator_has_no_document` |
| Delegator Service Endpoint | Its `type` is `DelegatorOOBI` | MUST | all | done | `DO::a_delegated_identifier_names_an_introduction_to_its_delegator` |
| Delegator Service Endpoint | Its `id` is the SAID of the delegation seal | MUST | all | done | the same test: the `d` of the seal in the delegator's log |
| Delegator Service Endpoint | Its `serviceEndpoint` is a valid OOBI of the delegator | MUST | all | done | The same tests hold a URL that is given to the form of an OOBI that names the delegator. `DO::the_rule_gives_the_introduction_to_a_delegator_with_witnesses`, `RE::the_delegators_service_is_made_and_held_by_the_rule`, `CL::a_delegated_identifier_is_published_with_its_delegators_service_by_the_rule`: with none given it is made from the location a witness of the delegator signed, and one that names a witness is held to that. No request is made to the URL |
| Delegator Service Endpoint | The service is not proof of the delegation | MUST NOT | resolver | done | The delegation is proved by the seal in the delegator's log, which openkeri verifies before the event is in the log |

## The transformations

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Transformation to `did:web` | No transformation unless a `did:webs` document was derived and its DID is a designated alias | MUST NOT | all | done | `TR::a_document_the_transformation_cannot_be_applied_to_is_refused`: `alsoKnownAs` must have the `did:web` form |
| Transformation to `did:web` | `id` and `controller` are set to the `did:web` DID; a method's `controller` that was the subject too | MUST | all | done | `TR::the_did_web_example_of_the_specification`, byte for byte |
| Transformation to `did:web` | The `did:web` entry of `alsoKnownAs` is replaced with the `did:webs` DID | MUST | all | done | the same test |
| Transformation to `did:web` | Nothing else is changed | MUST NOT | all | done | `TR::nothing_but_the_subject_is_rewritten` |
| Transformation to `did:webs` | No transformation unless the document is a `did:web` one with the `did:webs` DID as an alias | MUST NOT | all | done | `TR::a_document_the_transformation_cannot_be_applied_to_is_refused` |
| Transformation to `did:webs` | A `did:web` document is not a `did:webs` document without verification | MUST NOT | resolver | done | `resolve` transforms only beside a verified stream, and compares: `RE::a_document_that_is_not_the_one_the_stream_gives_fails` |
| Transformation to `did:webs` | `id` and `controller` are set to the `did:webs` DID; a method's `controller` that was the subject too | MUST | all | done | `TR::the_did_webs_example_of_the_specification`, byte for byte |
| Transformation to `did:webs` | The `did:webs` entry of `alsoKnownAs` is replaced with the `did:web` DID | MUST | all | done | the same test |
| Transformation to `did:webs` | Nothing else is changed | MUST NOT | all | done | `TR::nothing_but_the_subject_is_rewritten` |
| Transformation to `did:webs` | A resolver uses this transformation when it resolves | MUST | resolver | done | `RE::what_is_published_resolves_to_the_derived_document` |

## Key state

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Key state events | Both kinds of establishment event are accounted for | MUST | all | done | `DO::a_version_is_the_document_at_that_sequence_number` |
| Key state events | Each change of key state is in the document | MUST | all | done | the same test |
| Key state events | An event with no next keys ends rotation | MUST | all | done | `DO::an_identifier_with_no_next_keys_is_deactivated` |
| Key state events | A rotation is to the keys committed to | MUST | all | done | openkeri: `conformance/keri.md` |
| Key state events | The inception event is first, defines the first keys, and commits to next keys if transferable | MUST | all | done | openkeri |
| Key state events | Rotation events come after, commit to next keys, and change the state only to committed keys | MUST | all | done | openkeri |
| Delegation key state events | A delegation starts with a delegated inception, and changes by delegated rotation | MUST | all | done | openkeri; `DO::a_delegated_identifier_names_an_introduction_to_its_delegator` |

## Designated aliases

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Designated Aliases | The attestation has the set of AID controlled identifiers | MUST | controller | done | `AL::the_example_of_the_reference_implementation`; `RE::a_designation_that_is_not_what_its_schema_allows_is_refused` |
| Designated Aliases | Authorized identifiers are reflected in the document and its metadata | MUST | all | done | `DO::the_designated_aliases_example_of_the_specification` |
| Designated Aliases | Another `did:webs` of the AID is in `alsoKnownAs` and in `equivalentId` | MUST | all | done | the same test |
| Designated Aliases | A `did:web` of the AID is in `alsoKnownAs` and not in `equivalentId` | MUST, MUST NOT | all | done | the same test |
| Designated Aliases | `did:keri:<AID>` is in `alsoKnownAs` and not in `equivalentId` | MUST, MUST NOT | all | done | the same test |

## Parameters and metadata

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Support for `versionId` | A value is the sequence number of an event of the stream | MUST | resolver | done | `DI::the_parameters_of_a_resolver_are_read`; `DO::a_version_is_the_document_at_that_sequence_number`: a number beyond the log is refused |
| Support for `versionId` | The document is built from the events up to and with that one | MUST | resolver | done | the same test |
| Support for `transformKeys` | The parameter is implemented | MUST | resolver | done | `JsonWebKey`, `CesrKey`, `Multikey` and `Ed25519VerificationKey2020`: `DI::the_parameters_of_a_resolver_are_read`, `RE::the_keys_come_in_the_form_asked_for`. Another value, and a form the keys do not have, is `FEATURE_NOT_SUPPORTED`: `RE::a_key_format_the_keys_do_not_have_is_not_supported` |
| `CesrKey` and `publicKeyCesr` | The type `CesrKey` with the property `publicKeyCesr` may be available | MAY | resolver | done | `DO::the_cesr_key_example_of_the_specification` |
| Use of `versionId` | The metadata's `versionId` is the `s` of the last event used | MUST | resolver | done | `DO::a_version_is_the_document_at_that_sequence_number`. Written in hexadecimal, as `s` is |
| Use of `versionId` | It equals the parameter where one was given | MUST | resolver | done | the same test |
| Use of `nextVersionId` | It is the `s` of the next event | MUST | resolver | done | the same test |
| Use of `nextVersionId` | It is present where the parameter was given and was not the last event | MUST | resolver | done | the same test |
| Use of `equivalentId` | No resolution unless the DID is in a valid, unrevoked designated aliases ACDC | MUST NOT | resolver | done | `RE::a_revoked_designation_designates_nothing`; `AL::a_designation_in_another_identifiers_registry_is_refused` |
| Use of `equivalentId` | It has the other designated `did:webs` DIDs of the AID | SHOULD | resolver | done | `DO::the_designated_aliases_example_of_the_specification` |
| Use of `equivalentId` | The resolved DID is not required to be in it | MUST NOT | resolver | done | the same test |

## Security

| § | requirement | level | binds | status | evidence |
|---|---|---|---|---|---|
| Security Considerations | Authenticity does not depend on the host; the stream is verified | MUST | resolver | done | `RE::a_document_that_is_not_the_one_the_stream_gives_fails`; the fuzz target `webs_resolve` |
| Common security threats | A document is accepted only when derived from a verified stream; hosted JSON alone is not trusted | MUST | resolver | done | the same tests |
| Common security threats | A host or path is not an alias unless designated | MUST NOT | resolver | done | `RE::an_identifier_that_is_not_a_designated_alias_does_not_resolve` |
| Common security threats | Controllers use pre-rotation and rotate after a compromise | SHOULD | controller | not owed | - |
| Common security threats | Controllers and resolvers use witnesses and watchers against duplicity | SHOULD | all | done | As the three rows of "AID controlled identifiers": receipts, the streams of the other locations, and watchers' notices |
| Common security threats | Controllers keep publishing; resolvers may find other locations through aliases | MUST, MAY | all | done | `RE::a_deactivated_identifier_is_published_in_its_final_state`; `equivalentId` lists the other locations, and a redirect to one is followed: `NE::an_identifier_that_moved_is_followed_to_its_new_location` |
| Common security threats | Resolvers apply KERI verification against replay | MUST | resolver | done | `RE::rotated_keys_need_the_document_published_again`: files of two times do not resolve together. Old files that belong together do resolve: a shorter stream is a prefix of a longer one, and a watcher's notice of a later event does not refuse it |
| Using HTTPS | The files are hosted over HTTPS | SHOULD | host | done | `serve` has no plain form, and the resolver asks over HTTPS only: `NE::a_host_that_is_not_trusted_or_not_https_is_not_asked` |
| Using HTTPS | The server's certificate matches the host name of the identifier | MUST | resolver | done | `NE::the_certificate_names_the_host_of_the_identifier`; the check is rustls |
| Using HTTPS | An IP address may be the host, and then the certificate names it | MAY, MUST | resolver | done | the same test |
| Using HTTPS | The URL and the certificate do not contradict each other | MUST NOT | resolver | done | the same test |
| Using HTTPS | A certificate may be self-issued or of an unknown authority, and is valid for the client: trusted, signed, not expired or revoked, with a whole chain | MAY, MUST | resolver | done | `Resolver::with_roots`: `NE::a_host_that_is_not_trusted_or_not_https_is_not_asked`. Revocation of a certificate is not asked for: rustls checks none without a list |
| Using HTTPS | Each URL of a redirect chain meets the same rules | MUST | resolver | done | A redirect is followed only to the `https` URL of a `did.json`, and each request is made with the same roots and limits: `NE::an_identifier_that_moved_is_followed_to_its_new_location`. A redirect to a place without HTTPS is not followed: `NE::an_answer_that_is_not_the_file_is_refused` |
| International Domain Names | The identifier keeps the syntax of DID Core; punycode or percent encoding may hold other characters | MUST, MAY | all | done | `DI::a_host_is_held_to_the_grammar_and_to_the_rules_for_a_host_name`: a punycode label is read, and a character outside the grammar is refused |
| International Domain Names | Treat the identifier as a URL, with caution about IRIs | RECOMMENDED | all | not owed | - |
| Concepts for securing | Data of the highest security is anchored to a KEL, directly or through a TEL | MUST | all | done | `RE::a_stream_that_does_not_verify_fails`: a registry event with no anchor is refused |
| Concepts for securing | Discovery data is ordered by BADA-RUN, with its date and the key state | MUST | all | done | `DO::a_mailbox_and_an_agent_are_services_once_authorized_and_located`: openkeri's endpoint records; `conformance/keri.md` |
| Concepts for securing | A resolver uses KRAM for what it is served | SHOULD | resolver | partial | The resolver fetches the two files by a `GET`, as "Read (Resolve)" has it, and a file has no signed request. It asks no service endpoint itself. A caller asks its watchers with `openkeri_net::Client::key_state`, which signs a query with its time, and gives the notices to the resolver |
