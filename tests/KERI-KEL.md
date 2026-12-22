# keripy's recorded decisions

`tests/keri_kel.rs` runs the keripy fixtures of keri-kel (see
`tests/data/keri-kel/README.md`) through this crate. Each fixture records what
keripy 1.3.6 did with each message: its decision and a snapshot after it. The
test gives each message to the part of this crate that takes it, in order and
on the same clock. It then compares the decision and the snapshot.

The keri-kel READMEs have sections on where keri-kel itself differs from
keripy. Those are keri-kel's choices. This test compares this crate with what
keripy did.

A step agrees when the decision is the same and the snapshot shows no
difference. Every other step is in the list `EXPLAINED` in the test, with the
rule below that explains it, this crate's decision and the differences it
shows. The test fails if any of them changes, or if a rule is not in this file.

The specification cited is the KERI specification of the Trust over IP KERI
working group, at commit fbdd4a6. keripy is cited by file and line at 1.3.6.

## Results

| Fixture | Steps | Agree | Explained |
|---|---|---|---|
| kever | 41 | 40 | 1 |
| kevery | 16 | 16 | 0 |
| out-of-order | 25 | 25 | 0 |
| recovery | 21 | 19 | 2 |
| delegation | 27 | 25 | 2 |
| delegated-recovery | 42 | 37 | 5 |
| local | 28 | 13 | 15 |
| delegables | 35 | 25 | 10 |
| expiry | 34 | 32 | 2 |
| validator-receipts | 27 | 25 | 2 |
| endpoints | 17 | 15 | 2 |
| observations | 13 | 13 | 0 |
| key-state-notices | 22 | 17 | 5 |
| adjudication | 20 | 15 | 5 |
| queries | 26 | 20 | 6 |
| exchanger | 52 | 30 | 22 |
| tever | 62 | 55 | 7 |
| tevery | 74 | 60 | 14 |

## How decisions are named

Each step's decision is one of: accepted, a duplicate, recovered (a rotation
that supersedes), receipted, escrowed with a reason, or refused. A few names
differ between the two and are mapped before the comparison.

| Rule | Mapping |
|---|---|
| M1 | keripy's `Kever` says only that it accepted. A recovery here counts as accepted there. |
| M2 | A receipt of an event that waits joins that event here and waits with it. keripy keeps it apart in its receipt escrow. Both count as a receipt that waits. |
| M3 | A witness's receipt couple stays a couple here. keripy turns it into an indexed witness signature. Both count as one witness receipt. |
| M4 | keripy keeps a copy of a remote event it has since taken locally until its escrow times out. Here the local copy takes its place. Only events not yet held count. |
| M5 | keripy raises one error for a registry event before its registry and for one before the event it follows. Both are "waits for a prior event". |
| M6 | keripy raises one error for a reply that is not newer than the one kept and for one no signature establishes. Both are refusals. |
| M7 | A registry event already held is a duplicate. This crate takes it again with no change. keripy's `Tever` takes it again, and its `Tevery` calls it likely duplicitous. Another event in a held place is refused here. `Tevery` keeps no escrow for it, so it is refused there too. |
| M8 | keripy answers a registry query for a registry it does not hold with nothing. This crate's observer answers 404. Both are "nothing". |
| M9 | keripy leaves an escrowed copy of a registry event it has since accepted until its escrow pass drops it. Only the events not held count. |
| M10 | keripy refuses a query with an error, this crate with an HTTP status. Both are refusals. |

## Differences keripy has and the specification does not require

Confidence is how sure we are that this crate is right and keripy is not
required by the specification.

| Rule | Steps | keripy | This crate | Why | Source | Confidence |
|---|---|---|---|---|---|---|
| B1 | kever `witnessed/rotation_adding_a_current_witness` | Refused | Accepted | The specification appends the backer add list to the current list and skips an AID already there. keripy refuses a list that names a current witness. This crate's tests `k5` and conformance row 89 cover it. | Spec "Backer add list"; keripy `core/eventing.py` 2207–2209 | High |
| B2 | recovery `recovery_supersedes_interactions/superseded_interaction_again` | Kept in its likely-duplicitous escrow | Refused | An event that may not supersede cannot be first seen at all. Nothing can make it valid later. | Spec "Superseding Recovery"; keripy `core/eventing.py` 3928–3959 | High |
| B3 | recovery `recovery_keeps_the_witnesses/recovery_rotation` | Recovered | Refused | keripy ignores the cut and add lists of a rotation at or below its latest sequence number, so the witnesses stay as they were. The specification has no such exception. This crate applies them to the witnesses before the superseded event, and the witness signatures attached do not then meet the threshold of the new list. | Spec "Backer add list" and "Backer remove list"; keripy `core/eventing.py` 2184 | Medium-high |
| B4 | delegation `wrong_source_is_repaired/delegated_inception_naming_the_wrong_event` | Accepted | Refused | The attached source couple names a delegator event that the delegator's log holds and that has no seal of this event. keripy looks for the seal elsewhere and repairs the couple. Here a couple the log contradicts is refused; the same event with no couple or the right one is taken. | Spec "Cooperative Delegation"; keripy `core/eventing.py` 2860–2874 | Medium |
| B5 | delegation `delegated_rotation_of_an_undelegated_identifier/delegated_rotation` | Accepted | Refused | A delegated rotation belongs to a delegated identifier, whose delegator its inception names. keripy skips delegation checks where there is no delegator. | Spec "Delegated Rotation Event Message Body" and "Cooperative Delegation"; keripy `core/eventing.py` 2747 | High |
| B6 | delegated-recovery `later_delegating_event_supersedes/second_delegated_rotation`, `superseding_rotation_found_by_escrow/second_delegated_rotation_without_source` | Recovered | Refused | A rotation that takes the place of the rotation at sequence number 1 follows the inception. Its keys must meet the next keys the inception committed to. keripy checks them against the next keys of the rotation it replaces. | Spec "Superseding Rules for Recovery"; keripy `core/eventing.py` 2464 | High |
| B7 | delegated-recovery `later_delegating_event_supersedes/first_delegated_rotation_again`, `same_delegating_event_does_not_supersede/first_delegated_rotation_again` | Escrowed: partly signed | Duplicate | The same event offered again is a duplicate. keripy sends any delegated rotation at or below its latest sequence number through update again, which escrows it. | keripy `core/eventing.py` 3888–3893 | High |
| B8 | delegated-recovery `earlier_interaction_is_not_superseded/superseding_delegated_rotation` | Escrowed: delegation | Recovered | Rule A0 lets any rotation supersede an interaction at the same place that is not before another rotation. The delegator's anchor is held. keripy looks for the delegating event of the superseded event, finds none for an interaction, escrows this one and drops it later. | Spec "Superseding Rules for Recovery", A0; keripy `core/eventing.py` 2906–2924 | Medium-high |
| B9 | local, all 15 differing steps; delegables `delegate_records_its_approval/delegated_inception` | Accepted | Escrowed: partly witnessed, out of order or delegation | The specification says a controller or delegatee "can" sign and accept its own local event. It does not require it. This crate's controller holds its own event until its witnesses receipt it and, if delegated, its delegator anchors it. That is how `Promulgation` sends it out and waits (`src/witness.rs`). Later events wait as out of order. | Spec "Validation Rules"; conformance/keri.md rows 200–208 | Medium |
| B10 | validator-receipts `receipts_keripy_refuses_or_skips/receipt_with_a_bad_signature` | Receipted | Refused | keripy skips a receipt signature that does not verify and reports the message as a receipt. Here a receipt with a bad signature is refused. Neither keeps the signature. | Spec "Witnessing Policy" (inconsistent receipts are discarded); keripy `core/eventing.py` 4018–4021 | Medium |
| B11 | validator-receipts `quadruples_attached_to_events/interaction_with_a_bad_quadruple` | Accepted | Refused | keripy drops an attached receipt quadruple that does not verify and takes the event. Here the whole message is refused. The event can come again without the bad attachment. | keripy `core/eventing.py` 4221–4313 | Medium |
| B12 | exchanger `signatures_that_do_not_count`, all 4 steps | Escrowed, then kept in escrow | Refused | keripy drops a signature that does not verify over the exchange and escrows the message as partly signed. Here a message with a signature that does not verify is refused. | keripy `peer/exchanging.py` 94–102 | Medium |
| B13 | tever `refused/inception_with_another_events_anchor`, `refused/inception_with_a_wrong_said_in_the_couple` | Escrowed: anchor | Refused | The couple names an issuer event that the issuer's log holds and that has no seal of this registry event. Nothing can supply it later. | keripy `vdr/eventing.py` 1292–1294 (`valAnchorBigs`) | Medium |
| B14 | tever `backed_registry/inception_with_a_strangers_signature`, `backed_registry/rotation_signed_by_the_backers_before` | Escrowed: backers | Refused | keripy drops a backer signature that does not verify and escrows the event. Here a signature that does not verify against the event's backers is refused. | keripy `vdr/eventing.py` 1288, 1313 | Medium |
| B15 | tevery `backed_registry/second_rotation`, `backed_registry/sweep_with_the_registry_rotated_twice` | Leaves the rotation unsigned | Accepted | keripy escrows an out-of-order registry rotation without its backer signatures. When the prior rotation comes, it takes the escrowed one again with no signatures and moves it to the unsigned escrow. That is a keripy fault. | keripy `vdr/eventing.py` 1599, 1983–2006, 2057 | High |
| B16 | tevery `queries/events_of_a_registry` | Replays the registry's own events | Replays them and the credentials' | Neither specification defines the `tels` query. This crate's observer sends the credentials' events with the registry's. | keripy `vdr/eventing.py` 1615 (`processQuery`) | Medium |
| B17 | tevery `queries/state_of_a_registry_and_a_credential`, `queries/state_of_a_credential_not_issued` | Refused (a `TypeError`) | Accepted | keripy fails on a `tsn` query that names a credential. That is a keripy fault. | keripy `vdr/eventing.py` 1615 (`processQuery`) | High |
| B18 | endpoints `grants_keripy_refuses/grant_of_an_unknown_role` | Refused | Accepted | keripy keeps a closed list of roles. The KERI specification does not close the list. | keripy `core/eventing.py` 4432 | Medium |
| B19 | key-state-notices `older_notice_after_a_newer_one/older_notice` | Accepted | Refused | keripy looks up the notice it kept under the wrong key, finds none and keeps an older notice. The best-available-data rule keeps the newer. The keri-kel README describes it. | keripy `core/eventing.py` 4655–4661, `core/routing.py` 283 | High |
| B20 | queries `log_replays/mailbox` | Answered | Refused (404) | A mailbox read here needs the mailbox owner's signature. keripy's check is commented out. | keripy `core/eventing.py` 4937–4952 | Medium-high |
| B21 | endpoints `role_granted_and_withdrawn/withdrawal_again` | Accepted | Refused | The same reply offered again changes nothing in either. keripy's end role handler takes it again; its location handler does not. Here both say it was taken before. | keri-kel `endpoints-keripy/README.md` | High |
| B22 | exchanger `single_signer/message_again` | Saved | Refused | The same exchange message offered again changes nothing in keripy's store, but keripy runs the route's handler on it again. Here a message that opened its chain is taken once, so no caller acts on it twice. A message with no prior opens a chain in keripy's version 1. Taken again, it would start its chain over. | keripy `peer/exchanging.py` 155–164, 266–288 | High |

## Parts this crate does not model

| Rule | Steps | keripy | This crate |
|---|---|---|---|
| C1 | delegables: `approved_delegation` (2), `approval_naming_the_wrong_event`, `witnessed_delegate`, `delegate_records_its_approval/delegator_anchors_the_inception`, `unapproved_delegation_expires` (4) | A delegator holds a delegated event until its own approval (`setAes`), then holds it as approved. | The delegator takes the delegated event once its own log anchors it. There is no separate approval step, and nothing to expire. The delegate records the anchor as its source couple. |
| C2 | expiry `likely_duplicitous/a_second_later` | Drops a likely-duplicitous event after an hour. | Keeps every fork as evidence of duplicity (`Kel::forks`). |
| C3 | expiry `query/key_state_query`; queries `log_replays/log_by_an_anchor_no_event_holds`, `queries_wait_for_the_log` (4) | Escrows a query it cannot answer yet and answers it later. | No query escrow. A query that cannot be answered gets 404, and the asker asks again. The key event log itself takes no queries. |
| C4 | adjudication `no_reports`, `too_few_ahead`, `zero_threshold`, `ahead_hides_behind`, `threshold_above_the_watchers` | Adds up watchers' reports against a threshold and raises a cue. | Compares each watcher's notice with the log (`notice::compare`); `watch::poll` compares watchers with each other. There is no threshold of watchers. |
| C5 | key-state-notices `trusted_sources_only` (4) | With its strict policy, keeps a notice only from the identifier, its witnesses or a configured watcher. | Keeps any notice whose signer is its source. The caller chooses whose notices to trust. |
| C6 | exchanger `signatures_arrive_apart` (3), `escrow_runs_out` (4) | Gathers signatures of one exchange across messages in a partly signed escrow, which times out. | An exchange waits only for its sender's log. It does not gather signatures across messages; `group` does that for proposed events. |
| C7 | exchanger `handler_refuses` (4) | A route handler may refuse an exchange before it is saved. | `Exchanges::accept` keeps any verified exchange. Routes are handled by the caller. |
| C8 | exchanger `essr_payloads` (7) | Reads an ESSR exchange: its attributes are the digest of payloads in a `-Z` group. | Does not read it. The message is refused. |
| C9 | tever `refused/issuance_as_an_inception`, `refused/issuance_of_another_registry`, `backed_registry/rotation_out_of_order` | keripy's `Tever` is one registry with no escrow, and refuses these. | `Registries` holds many registries and escrows each until its registry or prior event comes. |
| C10 | tevery `out_of_order` (4), `anchorless` (3), `backed_registry/inception`, `backed_registry/rotation` | Takes escrowed registry events only when its escrows are processed. | Takes them as soon as what they wait for arrives. The snapshots differ until keripy's next pass; a later offer of the same event is then a duplicate here. |

## Defects found and fixed

- A remote copy of an event the validator's own log already holds no longer
  waits as a misfit. It brings only signatures and receipts, each verified as
  it joins (`src/kel.rs`, in `take`).
- A second inception is a fork. It was refused as a stale interaction
  (`src/kel.rs`).
- A receipt of another event at a place the log holds is refused where
  nothing can supersede the event held. It waited (`src/kel.rs`, in
  `attach`).
- A location reply whose URL is not of its scheme is refused
  (`src/endpoint.rs`).
- A `logs` query answers from keripy's `fn`, the first-seen number, and sends
  the delegator's log with a delegated one (`src/http.rs`).
