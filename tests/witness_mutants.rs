//! Tests that kill the mutants of `src/witness.rs` that no other test caught (test plan 3.2).
//! Each test holds the code to one behaviour that a mutant of it changes. The mutant no test can
//! catch, because it changes nothing a caller can observe, is listed with the reason at the end
//! of the file.

use openkeri::event::{incept, interact, receipt, Event, Inception, Message};
use openkeri::kel::{Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::store;
use openkeri::witness::{self, Answer, Promulgation, Promulgations, Witness, Witnessed};
use serde_json::json;

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, words: &str) {
    let error = result.unwrap_err();
    assert!(error.0.contains(words), "{error}");
}

fn receipt_of(witnessed: Witnessed) -> Message {
    match witnessed {
        Witnessed::Receipt(receipt) => *receipt,
        other => panic!("no receipt: {other:?}"),
    }
}

/// An identifier with one key, `signer(1)`, these witnesses and this tally.
fn inception(witnesses: &[String], tally: u64) -> Event {
    incept(&Inception {
        witnesses: witnesses.to_vec(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    })
    .unwrap()
}

fn keys(witnesses: &[u8]) -> Vec<String> {
    witnesses
        .iter()
        .map(|n| witness_key(*n).public_key())
        .collect()
}

// ---- the witness's gossip ----

/// A witness owes gossip once an event gains a receipt, and owes none once the gossip is planned.
/// Another witness's receipt that adds a signature makes gossip due again; the same receipt a
/// second time adds nothing and makes nothing due.
#[test]
fn gossip_is_due_only_when_a_receipt_adds_something() {
    let icp = inception(&keys(&[0, 1, 2]), 2);
    let mut w0 = Witness::new(witness_key(0)).unwrap();
    let mut w1 = Witness::new(witness_key(1)).unwrap();
    assert!(!w0.gossip_due());

    receipt_of(
        w0.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    assert!(w0.gossip_due());
    assert_eq!(w0.gossip(10).unwrap().len(), 2);
    assert!(!w0.gossip_due());

    let from_w1 = receipt_of(
        w1.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    assert_eq!(w0.receipt(from_w1.clone()).unwrap(), 1);
    assert!(w0.gossip_due());
    assert!(!w0.gossip(10).unwrap().is_empty());
    assert!(!w0.gossip_due());

    assert_eq!(w0.receipt(from_w1).unwrap(), 0);
    assert!(!w0.gossip_due());
    assert!(w0.gossip(10).unwrap().is_empty());
}

/// Gossip takes the other witnesses in turn, starting one further along each round, so that the
/// witness told first in one round is not told first in the next.
#[test]
fn each_round_of_gossip_starts_with_another_witness() {
    let icp = inception(&keys(&[0, 1, 2]), 2);
    let pre = icp.pre().to_string();
    let mut w0 = Witness::new(witness_key(0)).unwrap();

    receipt_of(
        w0.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    let first = w0.gossip(10).unwrap();
    assert_eq!(first.len(), 2);
    assert!(!w0.gossip_due());

    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    receipt_of(w0.witness(signed(ixn, &signer(1)), Source::Local).unwrap());
    let second = w0.gossip(1).unwrap();
    assert_eq!(second.len(), 1);
    assert_ne!(first[0].witness, second[0].witness);
}

// ---- a validator's tally ----

/// A witness counts once in a tally, whether its receipt is indexed by its place in the list or
/// a couplet of its key: a couplet counts for the witness whose key it names.
#[test]
fn a_receipt_by_key_counts_for_the_witness_it_names() {
    let witnesses = keys(&[0, 1, 2]);
    let icp = inception(&witnesses, 1);
    let pre = icp.pre().to_string();
    let mut shown = signed(icp.clone(), &signer(1));
    shown.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];
    let mut validator = Log::new();
    assert_eq!(validator.process(shown).unwrap(), Outcome::Accepted);
    assert_eq!(
        witness::tally(&validator, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        1
    );

    let mut by_key = Message::new(receipt(&pre, 0, icp.said()).unwrap(), vec![]);
    by_key.receipts = vec![(witnesses[1].clone(), witness_key(1).sign(&icp.raw))];
    assert_eq!(validator.process(by_key).unwrap(), Outcome::Receipted(1));
    let tally = witness::tally(&validator, &pre, 0).unwrap().unwrap();
    assert_eq!(tally.receipts, 2);
    assert_eq!(tally.witnesses, 3);
    assert!(witness::agreed(&validator, &pre, 0, Some(2)).unwrap());
    assert!(!witness::agreed(&validator, &pre, 0, Some(3)).unwrap());
}

// ---- the controller's spreading ----

/// A controller of an identifier with one witness, and its spreading of the inception.
fn one_witness() -> (Log, Promulgation, Event) {
    let icp = inception(&keys(&[0]), 1);
    let mut controller = Log::new();
    controller.own(icp.pre());
    let round = Promulgation::start(
        &mut controller,
        signed(icp.clone(), &signer(1)),
        Source::Local,
    )
    .unwrap();
    (controller, round, icp)
}

/// With one witness, its receipt is all there is to gather: once it answers, nothing more is due,
/// and the second pass makes no visit.
#[test]
fn a_witness_that_holds_everything_gathered_is_not_visited_again() {
    let (mut controller, mut round, icp) = one_witness();
    let mut w0 = Witness::new(witness_key(0)).unwrap();
    let visit = round.next().unwrap();
    assert_eq!(visit.message.event.said(), icp.said());
    let answer = receipt_of(w0.witness(visit.message, Source::Local).unwrap());
    round
        .visited(&mut controller, Answer::Receipt(Box::new(answer)))
        .unwrap();
    assert!(round.witnessed());
    assert!(round.next().is_none());
    refused(
        round.visited(&mut controller, Answer::Silent),
        "no visit is due",
    );
}

/// A witness sent the event answers with its receipt: "taken" is not an answer to the event.
#[test]
fn a_witness_sent_the_event_must_answer_with_its_receipt() {
    let (mut controller, mut round, _) = one_witness();
    refused(
        round.visited(&mut controller, Answer::Taken),
        "answers the event with its receipt",
    );
    // Nothing was recorded: the same visit is still due.
    assert!(round.next().is_some());
    assert!(!round.witnessed());
}

/// An answer that is not a `rct` message is refused, even when it is the event itself carrying
/// the witness's signature.
#[test]
fn an_answer_that_is_not_a_receipt_is_refused() {
    let (mut controller, mut round, icp) = one_witness();
    let mut not_rct = signed(icp.clone(), &signer(1));
    not_rct.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];
    refused(
        round.visited(&mut controller, Answer::Receipt(Box::new(not_rct))),
        "not a receipt of the event sent",
    );
    assert!(!round.witnessed());
}

/// A receipt that names another version of the event is refused, even when its signature is over
/// the event sent.
#[test]
fn a_receipt_of_another_version_is_refused() {
    let (mut controller, mut round, icp) = one_witness();
    let other = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut wrong = Message::new(receipt(icp.pre(), 0, other.said()).unwrap(), vec![]);
    wrong.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];
    refused(
        round.visited(&mut controller, Answer::Receipt(Box::new(wrong))),
        "not a receipt of the event sent",
    );
    assert!(!round.witnessed());
}

/// A witness may answer with a non-indexed receipt: a couplet of its key and signature. It is
/// taken as the witness's receipt at its place.
#[test]
fn a_receipt_by_the_witnesss_key_is_taken() {
    let (mut controller, mut round, icp) = one_witness();
    let mut couplet = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    couplet.receipts = vec![(witness_key(0).public_key(), witness_key(0).sign(&icp.raw))];
    round
        .visited(&mut controller, Answer::Receipt(Box::new(couplet)))
        .unwrap();
    assert!(round.witnessed());
    assert_eq!(round.message().witness_signatures[0].index, 0);
    assert_eq!(
        witness::tally(&controller, icp.pre(), 0)
            .unwrap()
            .unwrap()
            .receipts,
        1
    );
}

/// A couplet receipt by a witness whose key is not Ed25519 keeps the witness's algorithm when it
/// joins the event as an indexed signature, so the event as sent on encodes the signature under
/// its own code and a validator takes it.
#[cfg(feature = "secp256k1")]
#[test]
fn a_receipt_by_key_keeps_the_witnesss_algorithm() {
    use openkeri::keys::Algorithm;
    let w = Signer::new(Algorithm::Secp256k1, &[7; 32], false).unwrap();
    let icp = inception(&[w.public_key()], 1);
    let mut controller = Log::new();
    controller.own(icp.pre());
    let mut round = Promulgation::start(
        &mut controller,
        signed(icp.clone(), &signer(1)),
        Source::Local,
    )
    .unwrap();
    let mut couplet = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    couplet.receipts = vec![(w.public_key(), w.sign(&icp.raw))];
    round
        .visited(&mut controller, Answer::Receipt(Box::new(couplet)))
        .unwrap();
    let gathered = round.message();
    assert_eq!(
        gathered.witness_signatures[0].algorithm,
        Algorithm::Secp256k1
    );
    let mut validator = Log::new();
    let again = Message::parse_bytes(&gathered.encode_bytes().unwrap()).unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(
        validator
            .process(again.into_iter().next().unwrap())
            .unwrap(),
        Outcome::Accepted
    );
}

// ---- a spreading kept and taken up again ----

/// The record of a finished spreading with one witness, and the controller's log, which has
/// accepted the event.
fn finished() -> (Log, Vec<u8>) {
    let (mut controller, mut round, icp) = one_witness();
    let mut w0 = Witness::new(witness_key(0)).unwrap();
    let visit = round.next().unwrap();
    let answer = receipt_of(w0.witness(visit.message, Source::Local).unwrap());
    round
        .visited(&mut controller, Answer::Receipt(Box::new(answer)))
        .unwrap();
    assert_eq!(
        controller
            .kel(icp.pre())
            .unwrap()
            .event_at(0)
            .unwrap()
            .unwrap()
            .said(),
        icp.said()
    );
    (controller, round.record().unwrap())
}

/// The same record with other fields.
fn with_fields(record: &[u8], fields: serde_json::Value) -> Vec<u8> {
    let (_, body) = store::unpack(record).unwrap();
    store::pack(&fields, body)
}

/// A spreading of an event the log has accepted is taken up again where it was.
#[test]
fn a_spreading_of_an_accepted_event_resumes() {
    let (controller, record) = finished();
    let resumed = Promulgation::resume(&controller, &record).unwrap().unwrap();
    assert!(resumed.witnessed());
    assert!(resumed.next().is_none());
    assert_eq!(resumed.record().unwrap(), record);
}

/// A record must give what each witness holds, one entry for each witness.
#[test]
fn a_record_with_the_wrong_number_of_witnesses_is_refused() {
    let (controller, record) = finished();
    let fine = with_fields(&record, json!({ "holds": [[0]], "made": 1 }));
    assert!(Promulgation::resume(&controller, &fine).unwrap().is_some());
    for holds in [json!([]), json!([[0], [0]])] {
        let bad = with_fields(&record, json!({ "holds": holds, "made": 1 }));
        refused(
            Promulgation::resume(&controller, &bad).map(|_| ()),
            "gives what each witness holds",
        );
    }
}

/// A record may name only places in the witness list: with one witness, the only place is 0.
#[test]
fn a_record_naming_a_place_out_of_range_is_refused() {
    let (controller, record) = finished();
    let bad = with_fields(&record, json!({ "holds": [[0, 1]], "made": 1 }));
    refused(
        Promulgation::resume(&controller, &bad).map(|_| ()),
        "out of range",
    );
}

/// A record counts at most two passes of visits: 2N, and no more.
#[test]
fn a_record_counting_more_than_two_passes_is_refused() {
    let (controller, record) = finished();
    let two = with_fields(&record, json!({ "holds": [[0]], "made": 2 }));
    assert!(Promulgation::resume(&controller, &two).unwrap().is_some());
    let three = with_fields(&record, json!({ "holds": [[0]], "made": 3 }));
    refused(
        Promulgation::resume(&controller, &three).map(|_| ()),
        "more visits than two passes",
    );
}

/// A controller's spreadings are counted and listed by the event's digest.
#[test]
fn spreadings_are_counted_and_listed() {
    let icp = inception(&keys(&[0]), 1);
    let mut controller = Log::new();
    controller.own(icp.pre());
    let mut all = Promulgations::new();
    assert!(all.is_empty());
    assert_eq!(all.len(), 0);
    assert_eq!(all.iter().count(), 0);

    let said = all
        .start(
            &mut controller,
            signed(icp.clone(), &signer(1)),
            Source::Local,
        )
        .unwrap();
    assert_eq!(said, icp.said());
    assert!(!all.is_empty());
    assert_eq!(all.len(), 1);
    let listed: Vec<&String> = all.iter().map(|(said, _)| said).collect();
    assert_eq!(listed, [&said]);

    let other = incept(&Inception {
        witnesses: keys(&[1]),
        witness_threshold: 1,
        ..Inception::single(
            &signer(11).public_key(),
            &key_digest(&signer(12).public_key()),
        )
    })
    .unwrap();
    controller.own(other.pre());
    all.start(&mut controller, signed(other, &signer(11)), Source::Local)
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all.iter().count(), 2);
    all.remove(&said);
    assert_eq!(all.len(), 1);
}
