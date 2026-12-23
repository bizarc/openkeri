//! A refusal test for each check of `kel` that no other test reaches (test plan 3.1). Each
//! builds an input that breaks the one check and nothing else, and expects the check's own
//! error, so a test that passes for another reason fails here.

use openkeri::event::{incept, interact, receipt, rotate, Event, Inception, Message, Rotation};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::said::{self, Sad};
use openkeri::seal::Seal;
use openkeri::store::Memory;
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// One key (1), one next key (2), no witnesses.
fn terms() -> Inception {
    Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    )
}

/// The error a log gives for an inception with these terms, signed by key 1.
fn inception_refused(terms: &Inception) -> String {
    let icp = incept(terms).expect("the event is written");
    let mut log = Log::new();
    let message = Message::new(icp.clone(), vec![signer(1).sign_indexed(&icp.raw, 0)]);
    log.process(message).expect_err("refused").0
}

/// An event with its fields changed after it was written, its digest made again over `labels`.
fn edited(event: &Event, labels: &[&str], edit: impl FnOnce(&mut Sad)) -> Event {
    let mut ked = event.ked.clone();
    edit(&mut ked);
    let ked = said::saidify(&ked, labels).expect("digests");
    Event::from_sad(ked).expect("reads back")
}

fn refused_with(result: openkeri::error::Result<Outcome>, expected: &str) {
    match result {
        Err(e) => assert!(
            e.0.contains(expected),
            "expected '{expected}', got '{}'",
            e.0
        ),
        Ok(outcome) => panic!("expected '{expected}', got {outcome:?}"),
    }
}

/// A log holding an identifier with key 1 and next key 2.
fn started() -> (Log, Event) {
    let icp = incept(&terms()).unwrap();
    let mut log = Log::new();
    assert_eq!(
        log.process(signed(icp.clone(), &signer(1))).unwrap(),
        Outcome::Accepted
    );
    (log, icp)
}

fn rotation_terms(icp: &Event) -> Rotation {
    Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(3).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

// Witnesses.

#[test]
fn an_inception_that_lists_a_witness_twice_is_refused() {
    let mut terms = terms();
    terms.witnesses = vec![witness(1).public_key(), witness(1).public_key()];
    terms.witness_threshold = 1;
    assert!(inception_refused(&terms).contains("is listed twice"));
}

#[test]
fn a_witness_threshold_above_the_witnesses_is_refused() {
    let mut terms = terms();
    terms.witnesses = vec![witness(1).public_key()];
    terms.witness_threshold = 2;
    assert!(inception_refused(&terms).contains("does not fit 1 witnesses"));
}

#[test]
fn a_witness_threshold_of_zero_over_witnesses_is_refused() {
    let mut terms = terms();
    terms.witnesses = vec![witness(1).public_key()];
    terms.witness_threshold = 0;
    assert!(inception_refused(&terms).contains("a witness threshold of 0 does not fit 1 witnesses"));
}

#[test]
fn a_rotation_that_removes_a_witness_it_does_not_have_is_refused() {
    let (mut log, icp) = started();
    let mut terms = rotation_terms(&icp);
    terms.cuts = vec![witness(1).public_key()];
    let rot = rotate(&terms).unwrap();
    refused_with(
        log.process(signed(rot, &signer(2))),
        "which is not a witness",
    );
}

// Keys and thresholds.

#[test]
fn an_inception_with_no_keys_is_refused() {
    let icp = incept(&terms()).unwrap();
    let empty = edited(&icp, &["d", "i"], |ked| {
        ked.insert("k".into(), json!([]));
    });
    refused_with(
        Log::new().process(Message::new(empty, vec![])),
        "the signing threshold does not fit the keys",
    );
}

#[test]
fn a_signing_threshold_of_zero_is_refused() {
    let mut terms = terms();
    terms.threshold = Threshold::Simple(0);
    assert!(inception_refused(&terms).contains("the signing threshold does not fit the keys"));
}

#[test]
fn a_signing_threshold_above_the_keys_is_refused() {
    let mut terms = terms();
    terms.threshold = Threshold::Simple(2);
    assert!(inception_refused(&terms).contains("the signing threshold does not fit the keys"));
}

#[test]
fn a_next_threshold_above_the_next_keys_is_refused() {
    let mut terms = terms();
    terms.next_threshold = Threshold::Simple(2);
    assert!(inception_refused(&terms).contains("the next threshold does not fit the next keys"));
}

#[test]
fn a_next_threshold_with_no_next_keys_is_refused() {
    let mut terms = terms();
    terms.next = vec![];
    assert!(inception_refused(&terms).contains("the next threshold does not fit the next keys"));
}

#[test]
fn a_next_threshold_of_zero_over_next_keys_is_refused() {
    let mut terms = terms();
    terms.next_threshold = Threshold::Simple(0);
    assert!(inception_refused(&terms).contains("the next threshold does not fit the next keys"));
}

#[test]
fn a_next_key_commitment_that_is_not_a_digest_is_refused() {
    let mut terms = terms();
    terms.next = vec![signer(2).public_key()];
    assert!(inception_refused(&terms).contains("is not a digest"));
}

// The identifier.

#[test]
fn a_key_identifier_that_is_not_the_events_one_key_is_refused() {
    let mut terms = terms();
    terms.self_addressing = false;
    let icp = incept(&terms).unwrap();
    let other = edited(&icp, &["d"], |ked| {
        ked.insert("i".into(), Value::String(signer(7).public_key()));
    });
    refused_with(
        Log::new().process(signed(other, &signer(1))),
        "the identifier is a key and is not the event's one key",
    );
}

#[test]
fn a_delegated_inception_whose_identifier_is_a_key_is_refused() {
    let mut terms = terms();
    terms.delegator = Some(
        incept(&Inception::single(
            &signer(5).public_key(),
            &key_digest(&signer(6).public_key()),
        ))
        .unwrap()
        .pre()
        .to_string(),
    );
    let dip = incept(&terms).unwrap();
    let keyed = edited(&dip, &["d"], |ked| {
        ked.insert("i".into(), Value::String(signer(1).public_key()));
    });
    refused_with(
        Log::new().process(signed(keyed, &signer(1))),
        "a delegated identifier is the digest of its inception",
    );
}

/// A non-transferable identifier: its one key, which cannot rotate.
fn non_transferable() -> Inception {
    Inception {
        keys: vec![witness(9).public_key()],
        next: vec![],
        next_threshold: Threshold::Simple(0),
        self_addressing: false,
        ..terms()
    }
}

#[test]
fn a_non_transferable_identifier_accepts_with_nothing_more() {
    let icp = incept(&non_transferable()).unwrap();
    let mut log = Log::new();
    assert_eq!(
        log.process(signed(icp, &witness(9))).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn a_non_transferable_identifier_with_next_keys_is_refused() {
    let mut terms = non_transferable();
    terms.next = vec![key_digest(&signer(2).public_key())];
    terms.next_threshold = Threshold::Simple(1);
    let icp = incept(&terms).unwrap();
    refused_with(
        Log::new().process(signed(icp, &witness(9))),
        "a non-transferable identifier has no next keys, witnesses or anchored data",
    );
}

#[test]
fn a_non_transferable_identifier_with_witnesses_is_refused() {
    let mut terms = non_transferable();
    terms.witnesses = vec![witness(1).public_key()];
    terms.witness_threshold = 1;
    let icp = incept(&terms).unwrap();
    let message = Message {
        witness_signatures: vec![witness(1).sign_indexed(&icp.raw, 0)],
        ..signed(icp, &witness(9))
    };
    refused_with(
        Log::new().process(message),
        "a non-transferable identifier has no next keys, witnesses or anchored data",
    );
}

#[test]
fn a_non_transferable_identifier_with_anchored_data_is_refused() {
    let mut terms = non_transferable();
    terms.data = vec![json!({"d": key_digest(&signer(4).public_key())})];
    let icp = incept(&terms).unwrap();
    refused_with(
        Log::new().process(signed(icp, &witness(9))),
        "a non-transferable identifier has no next keys, witnesses or anchored data",
    );
}

// Rotations.

#[test]
fn a_delegated_rotation_of_an_identifier_with_no_delegator_is_refused() {
    let (mut log, icp) = started();
    let mut terms = rotation_terms(&icp);
    terms.delegated = true;
    let drt = rotate(&terms).unwrap();
    refused_with(
        log.process(signed(drt, &signer(2))),
        "a delegated identifier rotates with a delegated rotation, and no other identifier does",
    );
}

// Receipts.

fn receipt_of(event: &Event) -> Message {
    Message::new(
        receipt(event.pre(), event.sn().unwrap(), event.said()).unwrap(),
        vec![],
    )
}

#[test]
fn a_receipt_that_names_a_key_the_event_does_not_have_is_refused() {
    let (mut log, icp) = started();
    let mut message = receipt_of(&icp);
    message.signatures = vec![signer(1).sign_indexed(&icp.raw, 5)];
    refused_with(
        log.process(message),
        "a signature names key 5 and the event has 1 keys",
    );
}

#[test]
fn a_receipt_that_names_a_witness_the_event_does_not_have_is_refused() {
    let (mut log, icp) = started();
    let mut message = receipt_of(&icp);
    message.witness_signatures = vec![witness(1).sign_indexed(&icp.raw, 0)];
    refused_with(
        log.process(message),
        "a receipt names witness 0 and the event has 0 witnesses",
    );
}

#[test]
fn a_receipt_that_carries_a_seal_that_is_not_a_seal_source_is_refused() {
    let (mut log, icp) = started();
    let mut message = receipt_of(&icp);
    message.seals = vec![Seal::Digest {
        d: icp.said().to_string(),
    }];
    refused_with(
        log.process(message),
        "a seal attached to a receipt is a seal source",
    );
}

/// A second identifier, key 11, next key 12, whose inception anchors `data`.
fn sealer(data: Vec<Value>) -> Event {
    let mut terms = Inception::single(
        &signer(11).public_key(),
        &key_digest(&signer(12).public_key()),
    );
    terms.data = data;
    incept(&terms).unwrap()
}

#[test]
fn a_receipt_sealed_by_a_log_not_yet_held_waits() {
    let (mut log, icp) = started();
    let other = sealer(vec![]);
    let mut message = receipt_of(&icp);
    message.seals = vec![Seal::Event {
        i: other.pre().into(),
        s: 0,
        d: other.said().into(),
    }];
    assert_eq!(
        log.receive(message, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Endorsement)
    );
}

#[test]
fn a_receipt_sealed_by_an_event_that_does_not_seal_it_is_refused() {
    let (mut log, icp) = started();
    let other = sealer(vec![]);
    log.process(signed(other.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.seals = vec![Seal::Event {
        i: other.pre().into(),
        s: 0,
        d: other.said().into(),
    }];
    refused_with(log.process(message), "does not seal the receipted event");
}

// Endorsements.

#[test]
fn an_endorsement_by_a_key_the_endorser_does_not_have_is_refused() {
    let (mut log, icp) = started();
    let other = sealer(vec![]);
    log.process(signed(other.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.endorse(
        other.pre().into(),
        Some((0, other.said().into())),
        vec![signer(11).sign_indexed(&icp.raw, 3)],
    );
    refused_with(log.process(message), "an endorsement names key 3 and");
}

#[test]
fn an_endorsement_that_names_an_event_its_log_does_not_hold_there_is_refused() {
    let (mut log, icp) = started();
    let other = sealer(vec![]);
    log.process(signed(other.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.endorse(
        other.pre().into(),
        Some((0, icp.said().into())),
        vec![signer(11).sign_indexed(&icp.raw, 0)],
    );
    refused_with(
        log.process(message),
        "that is not the establishment event its log holds at sequence number 0",
    );
}

#[test]
fn endorsed_by_says_no_for_an_identifier_the_log_does_not_hold() {
    let (log, icp) = started();
    assert!(!log
        .endorsed_by("EUnknownUnknownUnknownUnknownUnknownUnknown_", 0, icp.pre())
        .unwrap());
}

// The store.

#[test]
fn a_log_that_holds_events_is_not_loaded_from_a_store() {
    let (mut log, _) = started();
    let store = Memory::new();
    let refused = log.load(&store).unwrap_err();
    assert!(
        refused
            .0
            .contains("a log that holds events is not loaded from a store"),
        "{refused}"
    );
}

#[test]
fn an_interaction_on_its_own_waits_for_its_log() {
    let icp = incept(&terms()).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut log = Log::new();
    assert_eq!(
        log.receive(signed(ixn, &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
}

// The event's own signatures and receipts.

#[test]
fn an_event_signed_by_a_key_it_does_not_have_is_refused() {
    let icp = incept(&terms()).unwrap();
    let message = Message::new(icp.clone(), vec![signer(1).sign_indexed(&icp.raw, 4)]);
    refused_with(
        Log::new().process(message),
        "a signature names key 4 and the event has 1 keys",
    );
}

#[test]
fn an_event_receipted_by_a_witness_it_does_not_have_is_refused() {
    let icp = incept(&terms()).unwrap();
    let message = Message {
        witness_signatures: vec![witness(1).sign_indexed(&icp.raw, 2)],
        ..signed(icp, &signer(1))
    };
    refused_with(
        Log::new().process(message),
        "a receipt names witness 2 and the event has 0 witnesses",
    );
}

#[test]
fn an_event_receipted_by_a_key_whose_receipt_does_not_verify_is_refused() {
    let icp = incept(&terms()).unwrap();
    let message = Message {
        receipts: vec![(witness(1).public_key(), witness(1).sign(b"something else"))],
        ..signed(icp, &signer(1))
    };
    refused_with(Log::new().process(message), "does not verify");
}

/// An inception with witness 1 and a threshold of 1, its receipt attached.
fn witnessed() -> Message {
    let mut terms = terms();
    terms.witnesses = vec![witness(1).public_key()];
    terms.witness_threshold = 1;
    let icp = incept(&terms).unwrap();
    Message {
        witness_signatures: vec![witness(1).sign_indexed(&icp.raw, 0)],
        ..signed(icp, &signer(1))
    }
}

#[test]
fn a_witness_receipt_by_key_that_does_not_verify_is_refused() {
    let message = witnessed();
    let bad = Message {
        witness_signatures: vec![],
        receipts: vec![(witness(1).public_key(), witness(1).sign(b"something else"))],
        ..message
    };
    refused_with(
        Log::new().process(bad),
        "the receipt of witness 0 does not verify",
    );
}

#[test]
fn a_receipt_the_log_already_holds_adds_nothing() {
    let message = witnessed();
    let icp = message.event.clone();
    let mut log = Log::new();
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    // The witness's receipt again, by key rather than by place: it is the one already held.
    let mut again = receipt_of(&icp);
    again.receipts = vec![(witness(1).public_key(), witness(1).sign(&icp.raw))];
    assert_eq!(log.process(again.clone()).unwrap(), Outcome::Receipted(0));
    // A receipt by a key that is no witness is held once, however often it comes.
    let mut other = receipt_of(&icp);
    other.receipts = vec![(witness(2).public_key(), witness(2).sign(&icp.raw))];
    assert_eq!(log.process(other.clone()).unwrap(), Outcome::Receipted(1));
    assert_eq!(log.process(other).unwrap(), Outcome::Receipted(0));
}

#[test]
fn a_seal_the_log_already_holds_adds_nothing() {
    let (mut log, icp) = started();
    let anchoring = sealer(vec![openkeri::event::seal(icp.pre(), 0, icp.said())]);
    log.process(signed(anchoring.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.seals = vec![Seal::Event {
        i: anchoring.pre().into(),
        s: 0,
        d: anchoring.said().into(),
    }];
    assert_eq!(log.process(message.clone()).unwrap(), Outcome::Receipted(1));
    assert_eq!(log.process(message).unwrap(), Outcome::Receipted(0));
}

#[test]
fn an_event_whose_endorsement_does_not_hold_is_refused() {
    let mut log = Log::new();
    let other = sealer(vec![]);
    log.process(signed(other.clone(), &signer(11))).unwrap();
    let icp = incept(&terms()).unwrap();
    let mut message = signed(icp.clone(), &signer(1));
    message.endorse(
        other.pre().into(),
        Some((0, other.said().into())),
        vec![signer(11).sign_indexed(&icp.raw, 3)],
    );
    refused_with(log.process(message), "an endorsement names key 3 and");
}

#[test]
fn an_endorsement_past_a_full_escrow_is_not_held() {
    let mut log = Log::new();
    log.escrow_limit = 0;
    let other = sealer(vec![]);
    let icp = incept(&terms()).unwrap();
    let mut message = signed(icp.clone(), &signer(1));
    message.endorse(
        other.pre().into(),
        None,
        vec![signer(11).sign_indexed(&icp.raw, 0)],
    );
    assert_eq!(
        log.receive(message, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
}

// Events out of place.

#[test]
fn an_interaction_where_the_log_holds_a_rotation_is_refused() {
    let (mut log, icp) = started();
    let rot = rotate(&rotation_terms(&icp)).unwrap();
    assert_eq!(
        log.process(signed(rot, &signer(2))).unwrap(),
        Outcome::Accepted
    );
    let stale = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    refused_with(
        log.process(signed(stale, &signer(1))),
        "the log holds a rotation at this sequence number, which supersedes an interaction",
    );
}

#[test]
fn only_a_delegated_event_is_checked_for_a_delegator() {
    let (log, icp) = started();
    let refused = log.check_delegated(&signed(icp, &signer(1))).unwrap_err();
    assert!(
        refused
            .0
            .contains("only a delegated inception or rotation is approved by a delegator"),
        "{refused}"
    );
}

// Escrows.

#[test]
fn a_receipt_that_waits_is_held_once() {
    let icp = incept(&terms()).unwrap();
    let mut message = receipt_of(&icp);
    message.receipts = vec![(witness(2).public_key(), witness(2).sign(&icp.raw))];
    let mut log = Log::new();
    for _ in 0..2 {
        assert_eq!(
            log.receive(message.clone(), Source::Remote).unwrap(),
            Outcome::Escrowed(Escrow::Receipt)
        );
    }
    assert_eq!(log.escrowed().len(), 1);
}

#[test]
fn a_second_copy_of_a_waiting_event_joins_it_among_others() {
    // Two identifiers' interactions wait for their inceptions; a second copy of the later one
    // finds its own escrowed copy past the other.
    let a = incept(&terms()).unwrap();
    let b = sealer(vec![]);
    let a1 = interact(a.pre(), 1, a.said(), vec![]).unwrap();
    let b1 = interact(b.pre(), 1, b.said(), vec![]).unwrap();
    let mut log = Log::new();
    log.receive(signed(a1, &signer(1)), Source::Remote).unwrap();
    log.receive(signed(b1.clone(), &signer(11)), Source::Remote)
        .unwrap();
    assert_eq!(
        log.receive(signed(b1, &signer(11)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    assert_eq!(log.escrowed().len(), 2);
}

#[test]
fn a_waiting_event_of_the_validators_own_identifier_waits_for_a_local_copy() {
    let icp = incept(&terms()).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut log = Log::new();
    // A local copy that came early, and a remote one: both wait for the inception.
    log.receive(signed(ixn.clone(), &signer(1)), Source::Remote)
        .unwrap();
    log.own(icp.pre());
    assert_eq!(
        log.process_local(signed(icp.clone(), &signer(1))).unwrap(),
        Outcome::Accepted
    );
    // The remote copy is not taken for the validator's own identifier.
    assert_eq!(log.kel(icp.pre()).unwrap().state().unwrap().sn, 0);
    assert_eq!(log.escrowed()[0].reason, Escrow::Misfit);
    log.receive(signed(ixn, &signer(1)), Source::Local).unwrap();
    assert_eq!(log.kel(icp.pre()).unwrap().state().unwrap().sn, 1);
}

#[test]
fn the_waiting_list_skips_events_that_wait_for_something_else() {
    let mut log = Log::new();
    let icp = incept(&terms()).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    log.receive(signed(ixn, &signer(1)), Source::Remote)
        .unwrap();
    assert!(log.wanted().unwrap().is_empty());
}

#[test]
fn a_ledger_record_given_twice_is_held_once() {
    let mut log = Log::new();
    let icp = incept(&terms()).unwrap();
    log.anchored_on_ledger(icp.pre(), icp.said(), "BRegistrar")
        .unwrap();
    log.anchored_on_ledger(icp.pre(), icp.said(), "BRegistrar")
        .unwrap();
    assert!(log.on_ledger(icp.pre(), icp.said(), "BRegistrar").unwrap());
}

// More of the identifier, endorsements and seals.

#[test]
fn a_digest_identifier_that_is_not_the_digest_of_its_inception_is_refused() {
    let icp = incept(&terms()).unwrap();
    let other = sealer(vec![]);
    let moved = edited(&icp, &["d"], |ked| {
        ked.insert("i".into(), Value::String(other.pre().to_string()));
    });
    refused_with(
        Log::new().process(signed(moved, &signer(1))),
        "the identifier is a digest and is not the digest of its inception",
    );
}

#[test]
fn an_endorsement_that_names_an_interaction_is_refused() {
    let (mut log, icp) = started();
    let other = sealer(vec![]);
    log.process(signed(other.clone(), &signer(11))).unwrap();
    let ixn = interact(other.pre(), 1, other.said(), vec![]).unwrap();
    log.process(signed(ixn.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.endorse(
        other.pre().into(),
        Some((1, ixn.said().into())),
        vec![signer(11).sign_indexed(&icp.raw, 0)],
    );
    refused_with(
        log.process(message),
        "that is not the establishment event its log holds at sequence number 1",
    );
}

#[test]
fn a_receipt_sealed_by_another_digest_at_the_sealers_place_is_refused() {
    let (mut log, icp) = started();
    let anchoring = sealer(vec![openkeri::event::seal(icp.pre(), 0, icp.said())]);
    log.process(signed(anchoring.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.seals = vec![Seal::Event {
        i: anchoring.pre().into(),
        s: 0,
        d: icp.said().into(),
    }];
    refused_with(log.process(message), "does not seal the receipted event");
}

#[test]
fn a_message_that_is_not_a_key_event_is_refused() {
    // A registry's issuance has a sequence number, as a key event does, and is not one.
    let icp = incept(&terms()).unwrap();
    let issuance = openkeri::tel::issue(
        icp.said(),
        "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
        "2027-01-01T00:00:00.000000+00:00",
    )
    .unwrap();
    refused_with(
        Log::new().receive(signed(issuance, &signer(1)), Source::Remote),
        "'iss' is not a key event",
    );
}

#[test]
fn a_local_event_that_came_early_is_taken_when_its_log_starts() {
    let icp = incept(&terms()).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut log = Log::new();
    assert_eq!(
        log.receive(signed(ixn, &signer(1)), Source::Local).unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    log.process_local(signed(icp.clone(), &signer(1))).unwrap();
    assert_eq!(log.kel(icp.pre()).unwrap().state().unwrap().sn, 1);
}

// Registrar backers.

#[test]
fn a_rotation_that_adds_a_registrar_backer_without_its_seal_is_refused() {
    let mut terms = terms();
    terms.witnesses = vec![witness(1).public_key()];
    terms.witness_threshold = 1;
    terms.config = vec!["RB".into()];
    terms.data =
        vec![json!({"bi": witness(1).public_key(), "d": key_digest(&witness(1).public_key())})];
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    let message = Message {
        witness_signatures: vec![witness(1).sign_indexed(&icp.raw, 0)],
        ..signed(icp.clone(), &signer(1))
    };
    let outcome = log.receive(message, Source::Remote).unwrap();
    // A registrar-backed event waits for its ledger as well as its receipts.
    if outcome != Outcome::Accepted {
        log.anchored_on_ledger(icp.pre(), icp.said(), &witness(1).public_key())
            .unwrap();
    }
    assert!(log.kel(icp.pre()).is_some());
    let mut rotation = rotation_terms(&icp);
    rotation.adds = vec![witness(2).public_key()];
    rotation.witness_threshold = 1;
    let rot = rotate(&rotation).unwrap();
    refused_with(
        log.process(signed(rot, &signer(2))),
        "anchors no registrar backer seal for it",
    );
}

// The store.

#[test]
fn a_log_that_holds_only_escrowed_messages_is_not_loaded_from_a_store() {
    let icp = incept(&terms()).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut log = Log::new();
    log.receive(signed(ixn, &signer(1)), Source::Remote)
        .unwrap();
    let refused = log.load(&Memory::new()).unwrap_err();
    assert!(
        refused
            .0
            .contains("a log that holds events is not loaded from a store"),
        "{refused}"
    );
}

// Delegation.

struct Delegation {
    log: Log,
    delegator: Event,
    approval: Event,
    dip: Event,
}

/// A delegator (key 30, next 31) and its delegate (key 40, next 41), the delegate's inception
/// anchored by the delegator's interaction at sequence number 1. Nothing of the delegate is
/// processed.
fn delegation() -> Delegation {
    let delegator = incept(&Inception::single(
        &signer(30).public_key(),
        &key_digest(&signer(31).public_key()),
    ))
    .unwrap();
    let dip = incept(&Inception {
        delegator: Some(delegator.pre().into()),
        ..Inception::single(
            &signer(40).public_key(),
            &key_digest(&signer(41).public_key()),
        )
    })
    .unwrap();
    let approval = interact(
        delegator.pre(),
        1,
        delegator.said(),
        vec![openkeri::event::seal(dip.pre(), 0, dip.said())],
    )
    .unwrap();
    let mut log = Log::new();
    log.process(signed(delegator.clone(), &signer(30))).unwrap();
    log.process(signed(approval.clone(), &signer(30))).unwrap();
    Delegation {
        log,
        delegator,
        approval,
        dip,
    }
}

#[test]
fn a_seal_source_at_another_place_than_the_anchor_is_refused() {
    let Delegation {
        mut log,
        approval,
        dip,
        ..
    } = delegation();
    let message = Message {
        seal_source: Some((2, approval.said().into())),
        ..signed(dip, &signer(40))
    };
    refused_with(
        log.process(message),
        "the seal source attached to the event is not the event of the delegator's log that anchors it",
    );
}

#[test]
fn a_seal_source_with_another_digest_than_the_anchor_is_refused() {
    let Delegation {
        mut log,
        delegator,
        dip,
        ..
    } = delegation();
    let message = Message {
        seal_source: Some((1, delegator.said().into())),
        ..signed(dip, &signer(40))
    };
    refused_with(
        log.process(message),
        "the seal source attached to the event is not the event of the delegator's log that anchors it",
    );
}

#[test]
fn a_receipt_with_the_seal_source_the_log_holds_adds_nothing() {
    let Delegation {
        mut log,
        approval,
        dip,
        ..
    } = delegation();
    let source = Some((1, approval.said().to_string()));
    let message = Message {
        seal_source: source.clone(),
        ..signed(dip.clone(), &signer(40))
    };
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    let again = Message {
        seal_source: source,
        ..receipt_of(&dip)
    };
    assert_eq!(log.process(again).unwrap(), Outcome::Receipted(0));
}

#[test]
fn a_receipt_whose_seal_source_the_delegators_log_does_not_reach_waits() {
    let Delegation {
        mut log,
        approval,
        dip,
        ..
    } = delegation();
    log.process(signed(dip.clone(), &signer(40))).unwrap();
    let message = Message {
        seal_source: Some((5, approval.said().into())),
        ..receipt_of(&dip)
    };
    assert_eq!(
        log.receive(message, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Endorsement)
    );
}

#[test]
fn a_receipt_whose_seal_source_does_not_seal_the_event_is_refused() {
    let Delegation {
        mut log,
        delegator,
        dip,
        ..
    } = delegation();
    log.process(signed(dip.clone(), &signer(40))).unwrap();
    let message = Message {
        seal_source: Some((0, delegator.said().into())),
        ..receipt_of(&dip)
    };
    refused_with(log.process(message), "does not seal the receipted event");
}

#[test]
fn a_delegated_rotation_recovers_over_an_interaction() {
    let Delegation {
        mut log,
        approval,
        dip,
        ..
    } = delegation();
    log.process(signed(dip.clone(), &signer(40))).unwrap();
    let ixn = interact(dip.pre(), 1, dip.said(), vec![]).unwrap();
    log.process(signed(ixn, &signer(40))).unwrap();
    let drt = rotate(&Rotation {
        delegated: true,
        keys: vec![signer(41).public_key()],
        next: vec![key_digest(&signer(42).public_key())],
        ..rotation_terms(&dip)
    })
    .unwrap();
    let anchor = interact(
        approval.pre(),
        2,
        approval.said(),
        vec![openkeri::event::seal(drt.pre(), 1, drt.said())],
    )
    .unwrap();
    log.process(signed(anchor, &signer(30))).unwrap();
    assert_eq!(
        log.process(signed(drt.clone(), &signer(41))).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(
        log.kel(dip.pre())
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        drt.said()
    );
}

// Logs read back through their store.

use openkeri::store::{self as kept, Change, Store, Stored};

/// A store holding two identifiers, key 1 and key 11, each with its inception and one
/// interaction.
fn two_logs() -> (Memory, [Event; 2]) {
    let a = incept(&terms()).unwrap();
    let b = sealer(vec![]);
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    for (event, by) in [(&a, 1), (&b, 11)] {
        let ixn = interact(event.pre(), 1, event.said(), vec![]).unwrap();
        for message in [signed(event.clone(), &signer(by)), signed(ixn, &signer(by))] {
            let outcome = stored.update(|log| log.process(message)).unwrap();
            assert_eq!(outcome.unwrap(), Outcome::Accepted);
        }
    }
    let (_, store) = stored.into_parts();
    (store, [a, b])
}

#[test]
fn a_log_read_back_twice_between_changes_is_read_once() {
    let (store, [a, b]) = two_logs();
    let log = Log::open_through(&store, 1).unwrap();
    assert_eq!(log.in_memory(), 1);
    // One of the two is out of memory: its second reading is the copy the first one read back.
    for event in [&a, &b] {
        let first = log.kel(event.pre()).unwrap();
        let second = log.kel(event.pre()).unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &second));
    }
    assert_eq!(log.in_memory(), 1);
}

#[test]
fn a_waiting_event_of_a_log_out_of_memory_is_tried_in_full() {
    let (store, [a, b]) = two_logs();
    let mut log = Log::open_through(&store, 1).unwrap();
    // An interaction at 3 of the first waits for the one at 2; then the second takes an event,
    // the first leaves memory, and the sweep tries the waiting event against the store.
    let a3 = interact(a.pre(), 3, a.said(), vec![]).unwrap();
    assert_eq!(
        log.receive(signed(a3, &signer(1)), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    let b1 = log
        .kel(b.pre())
        .unwrap()
        .event_at(1)
        .unwrap()
        .unwrap()
        .into_owned();
    let b2 = interact(b.pre(), 2, b1.said(), vec![]).unwrap();
    assert_eq!(
        log.process(signed(b2, &signer(11))).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(log.escrowed().len(), 1);
}

#[test]
fn a_waiting_event_of_an_unknown_identifier_stays_when_another_log_moves() {
    let a = incept(&terms()).unwrap();
    let a1 = interact(a.pre(), 1, a.said(), vec![]).unwrap();
    let mut log = Log::new();
    log.receive(signed(a1, &signer(1)), Source::Remote).unwrap();
    log.process(signed(sealer(vec![]), &signer(11))).unwrap();
    assert_eq!(log.escrowed().len(), 1);
}

#[test]
fn a_log_with_a_fork_opens_through_its_store() {
    let a = incept(&terms()).unwrap();
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    let one = interact(a.pre(), 1, a.said(), vec![json!({"d": a.said()})]).unwrap();
    let two = interact(a.pre(), 1, a.said(), vec![]).unwrap();
    for (message, expected) in [
        (signed(a.clone(), &signer(1)), Outcome::Accepted),
        (signed(one, &signer(1)), Outcome::Accepted),
        (signed(two, &signer(1)), Outcome::Duplicitous),
    ] {
        assert_eq!(
            stored.update(|log| log.process(message)).unwrap().unwrap(),
            expected
        );
    }
    let (_, store) = stored.into_parts();
    let log = Log::open_through(&store, 4).unwrap();
    assert!(log.kel(a.pre()).unwrap().is_duplicitous());
}

#[test]
fn a_store_record_out_of_its_form_is_refused() {
    let (mut store, [a, _]) = two_logs();
    let key = kept::key(&[a.pre(), &kept::number(0)]);
    let (_, body) = {
        let value = store.get("kel.event", &key).unwrap().unwrap();
        let (fields, body) = kept::unpack(&value).unwrap();
        (fields, body.to_vec())
    };
    store
        .apply(&[Change::put("kel.event", key, kept::pack(&json!({}), &body))])
        .unwrap();
    let refused = Log::open(&store).unwrap_err();
    assert!(refused.0.contains("not in its form"), "{refused}");
}

#[test]
fn a_store_that_records_an_event_twice_is_refused() {
    let (mut store, [a, _]) = two_logs();
    let value = store
        .get("kel.event", &kept::key(&[a.pre(), &kept::number(0)]))
        .unwrap()
        .unwrap();
    let (mut fields, body) = kept::unpack(&value).unwrap();
    fields["order"] = json!(9);
    store
        .apply(&[Change::put(
            "kel.event",
            kept::key(&[a.pre(), &kept::number(2)]),
            kept::pack(&fields, body),
        )])
        .unwrap();
    let refused = Log::open(&store).unwrap_err();
    assert!(
        refused.0.contains("which is not what the store records"),
        "{refused}"
    );
}

/// A chain of `length` identifiers, each delegated by the one before, in a store.
fn deep_chain(length: u8) -> (Memory, Event) {
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    let top = incept(&Inception::single(
        &signer(60).public_key(),
        &key_digest(&signer(61).public_key()),
    ))
    .unwrap();
    stored
        .update(|log| log.process(signed(top.clone(), &signer(60))))
        .unwrap()
        .unwrap();
    let (mut delegator, mut by) = (top, 60u8);
    for k in 1..length {
        let base = 60 + 2 * k;
        let dip = incept(&Inception {
            delegator: Some(delegator.pre().into()),
            ..Inception::single(
                &signer(base).public_key(),
                &key_digest(&signer(base + 1).public_key()),
            )
        })
        .unwrap();
        let approval = interact(
            delegator.pre(),
            1,
            delegator.said(),
            vec![openkeri::event::seal(dip.pre(), 0, dip.said())],
        )
        .unwrap();
        for message in [
            signed(approval, &signer(by)),
            signed(dip.clone(), &signer(base)),
        ] {
            assert_eq!(
                stored.update(|log| log.process(message)).unwrap().unwrap(),
                Outcome::Accepted
            );
        }
        (delegator, by) = (dip, base);
    }
    let (_, store) = stored.into_parts();
    (store, delegator)
}

/// KERI sets no limit on how deep delegations chain. Read back through its store, a log's
/// delegators are read from the root down before it, each handed to the next, so a chain far
/// deeper than the reads that may nest (16) opens through its store as it opens whole (A9 in the
/// local open-items list, fixed 19 December 2026). With room for one log in memory, every
/// delegator is read back from the store.
#[test]
fn a_log_whose_delegators_go_deep_is_read_back_through_its_store() {
    let (store, deepest) = deep_chain(20);
    let whole = Log::open(&store).unwrap();
    let through = Log::open_through(&store, 1).unwrap();
    let held = whole.kel(deepest.pre()).unwrap();
    let read_back = through.kel(deepest.pre()).unwrap();
    assert_eq!(
        read_back
            .replay_messages(0)
            .map(Result::unwrap)
            .collect::<Vec<_>>(),
        held.replay_messages(0)
            .map(Result::unwrap)
            .collect::<Vec<_>>()
    );
    assert_eq!(through.identifiers().count(), 20);
}

// The branches of `kel` that no test takes, and why no input reaches them (measured on 19
// December 2026 with `cargo llvm-cov --branch`; line numbers in `src/kel.rs` at that time).
//
// - `Escrows::forget`, a key the index does not hold, or a count left above zero (154, 156):
//   it is called only for a key event's copy, and the escrow holds one copy of each key event,
//   joining a second into the first.
// - A poisoned lock on the logs read back (564, 631): nothing panics while holding it.
// - A known identifier whose stored log reads back as nothing (601), or a record with no log
//   (2243): an identifier is known because the store holds a record of it.
// - `wanted`, a message waiting for receipts whose state no longer follows, or whose sequence
//   number does not read (694, 697): each sweep drops a waiting message that no longer holds,
//   and a message waits only after its sequence number was read.
// - `principal`, an identifier that is its own delegator (855): a delegated identifier is the
//   digest of an inception that names its delegator, so it cannot name itself.
// - `still_out_of_order`, a waiting message that is not a key event, or whose sequence number
//   does not read (1048, 1056): only a key event, its sequence number read, waits for the one
//   before it.
// - A receipt for an endorsement that cannot be written (1198): its fields come from an event
//   the log just accepted.
// - `changes`, a touched log or fork no longer in memory (2036, 2059, 2075, 2078): a log that
//   owes the store a write is never dropped from memory.
// - `read_back_with_order` with no store (2283), or for an identifier the store holds nothing
//   of (2294): it is called only through a store, and every log a stored event refers to is
//   in that store.
