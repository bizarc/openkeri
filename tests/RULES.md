# The rules a log enforces, each with its test

Each rule of the README's "The rules a log enforces", and each case of the
escrow paragraph after it, split into its separate checks. Each test starts
from a case the log accepts and changes only the one thing its rule covers,
then expects the rule's own error or outcome. A test named twice covers two
rules, each with a change of its own.

## The rules

| Rule | Test | What the test changes |
|---|---|---|
| **Inception.** The identifier is the event's digest | `kel_refusals::a_digest_identifier_that_is_not_the_digest_of_its_inception_is_refused` | The identifier is another inception's digest |
| **Inception.** ... or its one key | `kel_refusals::a_key_identifier_that_is_not_the_events_one_key_is_refused` | A key identifier that is another key than the event's one key |
| **Inception.** The signatures meet the event's own threshold | `rules::rule_inception_the_signatures_meet_the_events_own_threshold` | One signature of two, under a threshold of two |
| **Rotation.** The keys revealed are the ones the prior establishment event committed to by digest | `rules::a_rotation_to_a_key_that_was_not_committed_to_is_refused` | The rotation names and is signed by a key nothing committed to |
| **Rotation.** ... enough of them to meet that event's next threshold | `rules::rule_rotation_the_keys_revealed_meet_the_prior_next_threshold` | One of two committed keys signs, where the prior next threshold is two; the rotation's own threshold is met either way |
| **Rotation.** The current signing key cannot rotate; only a committed key can | `rules::rule_rotation_the_current_signing_key_cannot_rotate` | The rotation names and is signed by the current key instead of the committed one |
| **Interaction.** The signatures meet the current threshold | `rules::rule_interaction_the_signatures_meet_the_current_threshold` | One signature of two, under a threshold of two |
| **Order.** The sequence number continues the log | `rules::events_out_of_order_or_with_a_wrong_prior_are_refused` | An interaction at sequence number 2 where the log holds 1 event |
| **Order.** The prior digest continues the log | `rules::events_out_of_order_or_with_a_wrong_prior_are_refused` | An interaction at sequence number 1 whose prior digest is another digest |
| **Witnesses.** Enough of the identifier's witnesses signed the event | `rules::an_event_needs_receipts_from_enough_of_its_witnesses` | One receipt where the threshold is two |
| **Witnesses.** A witness is named by a key that cannot rotate | `k1::a_witness_with_a_transferable_key_is_refused` | One witness is named by a transferable key |
| **Witnesses.** A receipt message adds its receipts to the event it names | `rules::rule_witnesses_a_receipt_message_adds_its_receipts_to_the_event_it_names` | The receipt names another event's digest |
| **Endorsements.** A signature by an identifier that is neither the controller nor a witness names its signer | `rules::rule_endorsements_name_their_signer` | The endorsement names another identifier than the one whose key signed |
| **Endorsements.** ... and is checked against the keys of the signer's establishment event it names | `rules::rule_endorsements_are_checked_against_the_establishment_event_they_name` | The signature by the inception's key names the signer's rotation |
| **Endorsements.** ... or of the latest one | `rules::rule_endorsements_that_name_no_event_are_checked_against_the_latest` | Naming no event, the signature is by the inception's key, not the latest rotation's |
| **Seals.** A seal has the labels of its kind | `rules::rule_seals_have_the_labels_of_their_kind`, `rules::rule_seals_have_the_labels_of_their_kind_in_a_registrys_anchor` | The anchor of a delegated event, or of a registry event, has one label more than a key event seal |
| **Seals.** ... in their order | `rules::rule_seals_have_their_labels_in_order` | A key event seal's labels `s`, `i`, `d` instead of `i`, `s`, `d` |
| **Traits.** `EO` refuses interactions | `rules::rule_traits_eo_refuses_interactions` | The inception states `EO` |
| **Traits.** `DND` refuses delegated events | `rules::rule_traits_dnd_refuses_delegated_events` | The delegator's inception states `DND` |
| **Traits.** `RB` asks for a registrar backer seal for each backer | `kel_refusals::a_rotation_that_adds_a_registrar_backer_without_its_seal_is_refused` | A rotation of a log under `RB` adds a backer and anchors no seal for it |
| **Traits.** Of `RB` and `NRB` the later holds | `rules::rule_traits_of_rb_and_nrb_the_later_holds` | The inception states `NRB`, `RB` instead of `RB`, `NRB` |
| **Fields.** An event has the fields of its type | `rules::rule_fields_an_event_has_the_fields_of_its_type` | The inception without `c` |
| **Fields.** ... in their order | `rules::rule_fields_an_event_has_its_fields_in_their_order` | `kt` and `k` swapped |
| **Fields.** ... and no others | `rules::rule_fields_an_event_has_no_other_fields` | A field `x` added |
| **Delegation.** The delegator's log anchors a delegated event in a seal | `rules::rule_delegation_the_delegators_log_anchors_the_event_in_a_seal` | The delegator has not anchored the delegated inception |
| **Delegation.** A seal source couple may point at any event of the delegator's log that holds the seal | `attacks_trust::a_seal_source_couple_may_point_at_any_event_that_anchors_the_seal` | The couple points at the second of two events that anchor the rotation, then at one that anchors nothing |
| **Delegation.** ... and the log keeps the couple of the first such event | `attacks_trust::a_seal_source_couple_may_point_at_any_event_that_anchors_the_seal` | The couple the rotation came with points at the later anchor; a rival rotation anchored between the two still supersedes it (B1) |
| **Forks.** A second validly signed event at a sequence number the log holds makes the log duplicitous | `rules::two_valid_events_at_one_sequence_number_are_a_fork` | The second interaction unsigned (refused, no fork), then signed (a fork) |
| **Forks.** The log keeps the event it saw first and holds the other as evidence | `rules::two_valid_events_at_one_sequence_number_are_a_fork` | Which event the log holds at sequence number 1, and which in its forks |
| **Recovery.** A rotation supersedes an interaction at its sequence number, and every event after it | `rules::a_rotation_supersedes_interactions_and_recovers_the_log` | A rotation at sequence number 1 over interactions at 1 and 2 |
| **Recovery.** ... when no rotation has been accepted there or later | `rules::rule_recovery_only_where_no_rotation_is_accepted_there_or_later` | A rotation accepted at sequence number 2, or at 1, before the same recovering rotation comes |
| **Recovery.** An interaction offered where the log holds a rotation is refused | `kel_refusals::an_interaction_where_the_log_holds_a_rotation_is_refused` | An interaction at sequence number 1 after a rotation there |
| **Recovery.** A delegated rotation supersedes the latest delegated rotation at its sequence number | `k5::a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation` | After another rotation follows, a third version at sequence number 1 is a fork, whatever the delegator anchors |
| **Recovery.** ... when the delegator anchored it later: in a later event | `k5::a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation` | The delegator anchors the delegate's own rotation in a later event than the taken one |
| **Recovery.** ... later in one event's seal list | `k5::of_two_rotations_one_event_delegates_the_later_seal_holds` | Both seals in one event: the later seal supersedes, the earlier one is a fork |
| **Recovery.** ... or in an event that superseded the one that anchored the other | `k5::recovery_reaches_down_from_the_log_where_a_rule_is_met` | The delegator's recovery rotation anchors the delegate's own rotation |
| **Recovery.** ... and not in an event the delegator's log held before the one that anchored the other, though a rotation has since superseded that one | `attacks_trust::a_delegated_rotation_anchored_before_the_delegators_recovery_does_not_supersede` | The delegator anchored the delegate's own rotation at 2 and the taken one at 3, then recovered at 3: the own rotation, seen last, is a fork |
| **Recovery.** A delegated event stays accepted when the delegator's recovery supersedes the event that anchored it | `attacks_trust::a_delegated_rotation_stays_when_the_delegators_recovery_supersedes_its_anchor` | The delegator's recovery rotation takes the place of the interaction that anchored the delegated rotation; a validator that sees the rotation only after the recovery holds it in escrow |
| **First seen.** Each accepted event gets a first-seen number | `rules::rule_first_seen_each_accepted_event_gets_a_number` | A refused interaction gets none; accepted, it gets the next number |
| **First seen.** Superseded events stay | `rules::rule_first_seen_superseded_events_stay` | A recovery rotation over an interaction: the interaction stays, with its number |
| **First seen.** The log replays every event in the order it saw them | `rules::rule_first_seen_the_log_replays_every_event_in_the_order_it_saw_them` | The replay holds the interaction before the rotation at the same sequence number |
| **Local and remote.** A validator takes an event of an identifier it controls from a local source only | `rules::rule_local_an_identifier_the_validator_controls` | The same inception from a remote source |
| **Local and remote.** ... that it witnesses ... | `rules::rule_local_an_identifier_the_validator_witnesses` | The same inception from a remote source, at its witness |
| **Local and remote.** ... or that it delegates ... | `rules::rule_local_an_identifier_the_validator_delegates` | The same delegated inception from a remote source, at its delegator |
| **Local and remote.** A witness or a registrar that opens from its store again counts its own identifier from the start, so what it took on the controller's signatures holds again | `attacks_kel::duplicity_a_witness_that_discarded_a_version_opens_again_from_its_store`, `openkeri-serve` `attacks_kel::duplicity_a_registrar_that_took_events_before_its_ledger_opens_again_from_its_store` | The witness or registrar is stopped and opened from its store, which does not record its own identifier |
| **Exchanges.** A version 1 message with no prior opens its chain once | `attacks_kel::replay_an_exchange_message_is_not_taken_twice` | The message that opened the chain comes again |

## The escrow

Each test shows `Log::process` refusing the event, `Log::receive` holding
it, and the cure taking it in.

| Rule | Test | What the test changes |
|---|---|---|
| `Log::process` refuses what it cannot accept now; `Log::receive` holds in escrow what a later arrival may cure, and tries it again after each acceptance | `rules::rule_escrow_an_event_that_arrived_before_the_one_it_follows` | The interaction refused by `process`, held by `receive`, and taken when its inception is accepted |
| Held: an event that arrived before the one it follows | `rules::rule_escrow_an_event_that_arrived_before_the_one_it_follows` | The interaction comes before the inception |
| Held: an event with too few signatures | `rules::rule_escrow_an_event_with_too_few_signatures` | One signature of two; the second comes later |
| Held: an event with too few witness receipts | `rules::rule_escrow_an_event_with_too_few_witness_receipts` | No receipt; it comes later in a receipt message |
| Held: a delegated event its delegator has not yet anchored | `rules::rule_escrow_a_delegated_event_its_delegator_has_not_yet_anchored` | The delegator anchors it after it came |
| Held: a receipt for an event not yet held | `rules::rule_escrow_a_receipt_for_an_event_not_yet_held` | The receipt comes before its event |
| Held: an endorsement whose signer's log is not yet held | `rules::rule_escrow_an_endorsement_whose_signers_log_is_not_yet_held` | The endorser's inception comes after the endorsement |
| Held: a remote event that must come from a local source | `rules::rule_escrow_a_remote_event_that_must_come_from_a_local_source` | The validator's own inception from a remote source; then from a local one |
| The escrow has a limit | `rules::rule_escrow_has_a_limit` | The same second event, under a limit of one instead of two |
| The caller drops what has waited too long: the crate reads no clock | `rules::rule_escrow_the_caller_drops_what_has_waited_too_long` | The caller drops the held event before its cure comes; kept, it is taken |

## The recovery rotation

What `recovery.rotate` and `recovery.places` enforce on the log a recovery
page is given.

| Rule | Test | What the test changes |
|---|---|---|
| Without `sn`, the rotation follows the last event of the log | `attacks_trust::a_recovery_from_an_earlier_place_supersedes_the_taken_keys_interactions` | No `sn`, and `sn` at the end: the interactions stay |
| With `sn`, the rotation takes the place of the interactions from there on, and names them | `attacks_trust::a_recovery_from_an_earlier_place_supersedes_the_taken_keys_interactions` | `sn` 1 over interactions at 1 and 2, then `sn` 2 |
| `sn` is after the last establishment event (rule A0) | `attacks_trust::a_recovery_before_the_last_establishment_event_is_refused` | `sn` 0 and 1, where a rotation is at 1 |
| `sn` is no later than the end of the log | `attacks_trust::a_recovery_before_the_last_establishment_event_is_refused` | `sn` 4, where the log ends at 2 |
| Where the log holds two versions of an event, the rotation is at that sequence number or earlier | `attacks_trust::a_log_with_two_versions_of_an_event_is_recovered_from_before_them` | No `sn`, and `sn` 3, over two versions at 2 |
| ... and a log with two versions at or before its last establishment event is refused | `attacks_trust::a_log_with_two_versions_of_an_event_is_recovered_from_before_them` | Two versions at 1, then a rotation at 2 |

## Verification and evidence

| Rule | Test | What the test changes |
|---|---|---|
| A credential does not verify where a delegator up its issuer's chain holds a fork | `attacks_trust::a_duplicitous_delegator_up_the_chain_fails_the_credential` | The root delegator's log, then the middle one's, gets a second version of an interaction |
| A juror checks a receipt of the other version against the witnesses that version names | `attacks_trust::a_juror_checks_a_receipt_of_the_other_rotation_against_the_witnesses_it_names` | The other rotation cuts a witness and adds one |
| A controller party reopens with the local events it took, its own names known from the start of the replay | `api::a_controller_party_reopens_with_what_it_took_from_a_local_source` | The records lose the table of its own names, and `own` is given again |
| A log opened with names of its own writes those its store lacks | `attacks_trust::a_log_opened_with_names_of_its_own_writes_them_to_its_store` | Opened by `Log::open_owning` and `Log::open_through_owning` on an empty store, then opened with no name given |

## The rules of a vLEI

What `openkeri-vlei` holds a vLEI to. Each test is in
`openkeri-vlei/tests/rules.rs`. It starts from a chain that keeps every rule,
and expects the rule it breaks to fail and no other. The one exception is
noted.

| Rule | Test | What the test changes |
|---|---|---|
| `type`: the schema is one of the six published | `rule_type_another_schema` | The role credential names another schema |
| `disclosed`: the attributes and the edges are given in full | `rule_disclosed_attributes_or_edges_by_digest` | One, then the other, is given by its digest |
| `schema`: the credential validates against its schema | `rule_schema_an_attribute_it_does_not_have`, `rule_schema_a_date_that_is_none` | An attribute more; `dt` is not a date |
| `digests`: the attributes and the rules hold their own digests | `rule_digests_attributes_without_their_own` | The attributes without `d`, which the schema allows |
| `rules`: the clauses of the type, by their exact text | `rule_rules_the_digest_of_the_issuing_scripts`, `rule_rules_none_at_all` | The digest GLEIF's scripts state, for each type; no rules section in the QVI credential, which its schema allows |
| ... and nothing else | `rule_rules_another_text_or_one_more` | Another text, then a clause more. The schema refuses both too |
| `chain`: the one edge names a credential that is held, of the right type | `rule_chain_a_credential_withheld`, `rule_chain_a_credential_of_another_type` | The authorization is withheld; the edge names the legal entity's credential |
| `external-issuer`: a GEDA the policy names issued the QVI credential | `rule_external_issuer_one_the_policy_does_not_name` | The policy names another GEDA of the root, then no root |
| `root-delegation`: the root delegates the GEDA | `rule_root_delegation_another_root` | The policy names another root |
| `qvi-delegation`: a GEDA delegates the QVI | `rule_qvi_delegation_none_or_by_another` | The QVI is not delegated, then is delegated by the root itself |
| `issuer`: the issuer is the holder of the credential above | `rule_issuer_another_qvi` | Another QVI issues the role |
| `authorization-recipient`: the authorization goes to the legal entity's own QVI | `rule_authorization_recipient_another_qvi` | It goes to another QVI, which issues the role |
| `lei`: the form and the check digits | `rule_lei_check_digits_that_do_not_hold` | The last digit, in every credential below the QVI's |
| `lei-chain`: the LEI of the credential above | `rule_lei_chain_another_legal_entitys` | Another LEI, in each authorization and each role |
| `grace-period`: 90 days or more | `rule_grace_period_shorter_than_90_days` | 89 days; 90 is accepted |
| `holder`: an identifier whose keys can rotate | `rule_holder_an_identifier_that_cannot_rotate` | A key that cannot rotate; an abandoned identifier; a text that is no identifier |
| `named`: a name and a role | `rule_named_a_blank_name_or_role` | One, then the other, is blank |
| `authorized-holder`: the person the authorization names | `rule_authorized_holder_another_person` | Another holder |
| `authorized-name` | `rule_authorized_name_another` | Another name |
| `authorized-role` | `rule_authorized_role_another` | Another role |
| `not-revoked`: the credential and each above it | `rule_not_revoked_anywhere_in_the_chain` | Each of the four links is revoked, one at a time |
| `verifies`: openkeri verifies the credential | `rule_verifies_no_registry_shows_it` | The registries are not held |
| `accepted-type` | `rule_accepted_type` | The policy accepts official roles alone |
| `accepted-role` | `rule_accepted_role` | The policy accepts another role; the credential states none |
| `accepted-lei` | `rule_accepted_lei` | The policy accepts another LEI |
| `state-age`: no older than the policy allows | `rule_state_age_too_old_unknown_or_in_the_future` | A microsecond too old; not known; later than now |
| `gleif-keys`: several keys, and none signs alone | `rule_gleif_keys_one_key_or_one_that_signs_alone` | The GEDA has one key; a threshold of one in the GEDA, then in the root |
| `gleif-witnesses`: 5 or more, and a sufficient threshold | `rule_gleif_witnesses_too_few_or_a_low_threshold` | 4 witnesses; a threshold of 3 of 5 |
| `qvi-keys`: 3 or more, and none signs alone | `rule_qvi_keys_too_few_or_one_that_signs_alone` | 2 keys; a threshold of one |
| `qvi-witnesses`: 5 or more and a sufficient threshold, or a ledger registrar | `rule_qvi_witnesses_too_few_or_a_low_threshold` | 4 witnesses; a threshold of 3 of 5 |
| `qvi-delegates`: the QVI states `DND` | `rule_qvi_delegates_without_do_not_delegate` | The inception without it |
| `le-keys`: of several keys, none signs alone | `rule_le_keys_several_and_one_signs_alone` | A threshold of one of two; a single key is accepted |
| `signing-keys`: Ed25519 | `rule_signing_keys_of_another_algorithm` | The legal entity's keys are secp256k1 |
