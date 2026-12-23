//! Tests that kill the mutants of `src/kel.rs` that no other test caught (test plan 3.2). Each
//! test holds the code to one behaviour that a mutant of it changes. The mutants no test can
//! catch, because they change nothing a caller can observe, are listed with the reason at the
//! end of the file.

use std::sync::Arc;

use openkeri::event::{
    incept, incept_as, interact, receipt, rotate, rotate_as, Event, Format, Inception, Message,
    Rotation,
};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::registrar;
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::store::{self as kept, Change, Memory, Shared, Store, Stored};
use openkeri::threshold::Threshold;
use serde_json::json;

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

/// A second identifier: key 11, next key 12, its inception anchoring `data`.
fn sealer(data: Vec<serde_json::Value>) -> Event {
    let mut terms = Inception::single(
        &signer(11).public_key(),
        &key_digest(&signer(12).public_key()),
    );
    terms.data = data;
    incept(&terms).unwrap()
}

/// A third identifier: key 21, next key 22.
fn third() -> Event {
    incept(&Inception::single(
        &signer(21).public_key(),
        &key_digest(&signer(22).public_key()),
    ))
    .unwrap()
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

fn receipt_of(event: &Event) -> Message {
    Message::new(
        receipt(event.pre(), event.sn().unwrap(), event.said()).unwrap(),
        vec![],
    )
}

/// A receipt by key from witness 2, which is no witness of the identifiers here.
fn outside_receipt(event: &Event) -> (String, Vec<u8>) {
    (witness(2).public_key(), witness(2).sign(&event.raw))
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

/// A log that reads through an empty shared store, holding at most `limit` logs in memory,
/// with its changes written to the same store after each call.
fn through(limit: usize) -> Stored<Log, Shared<Memory>> {
    let shared = Shared::new(Memory::new());
    Stored::new(Log::open_through(&shared, limit).unwrap(), shared).unwrap()
}

fn take(stored: &mut Stored<Log, Shared<Memory>>, message: Message) -> Outcome {
    stored.update(|log| log.process(message)).unwrap().unwrap()
}

/// Two identifiers, the one with the lower identifier first.
fn by_name() -> [Event; 2] {
    let mut both = [incept(&terms()).unwrap(), sealer(vec![])];
    both.sort_by(|a, b| a.pre().cmp(b.pre()));
    both
}

fn signer_of(event: &Event) -> Signer {
    if event.pre() == incept(&terms()).unwrap().pre() {
        signer(1)
    } else {
        signer(11)
    }
}

// The key state.

/// `state_after` gives an interaction its own place and digest, not those of the event before.
#[test]
fn the_state_after_an_interaction_is_at_the_interaction() {
    let (log, icp) = started();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let state = log.state_after(&signed(ixn.clone(), &signer(1))).unwrap();
    assert_eq!(state.sn, 1);
    assert_eq!(state.said, ixn.said());
}

/// A rotation's next threshold, witness threshold and stated traits are its own, not the prior
/// event's.
#[test]
fn a_rotation_states_its_own_thresholds_and_traits() {
    let v2 = Format::v2(Kind::Json);
    let icp = incept_as(
        &Inception {
            witnesses: vec![witness(1).public_key()],
            witness_threshold: 1,
            ..terms()
        },
        v2,
    )
    .unwrap();
    let mut log = Log::new();
    let message = Message {
        witness_signatures: vec![witness(1).sign_indexed(&icp.raw, 0)],
        ..signed(icp.clone(), &signer(1))
    };
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    let rot = rotate_as(
        &Rotation {
            next: vec![
                key_digest(&signer(3).public_key()),
                key_digest(&signer(4).public_key()),
            ],
            next_threshold: Threshold::Simple(2),
            adds: vec![witness(3).public_key()],
            witness_threshold: 2,
            config: vec!["NRB".into()],
            ..rotation_terms(&icp)
        },
        v2,
    )
    .unwrap();
    let state = log.state_after(&signed(rot, &signer(2))).unwrap();
    assert_eq!(state.next_threshold, Threshold::Simple(2));
    assert_eq!(state.witness_threshold, 2);
    assert_eq!(state.config, vec!["NRB".to_string()]);
}

// Streams.

/// `receive_bytes` gives what it did with each message of the stream.
#[test]
fn a_stream_of_bytes_received_gives_an_outcome_for_each_message() {
    let icp = incept(&terms()).unwrap();
    let bytes = signed(icp, &signer(1)).encode_bytes().unwrap();
    let mut log = Log::new();
    assert_eq!(
        log.receive_bytes(&bytes, Source::Remote).unwrap(),
        vec![Outcome::Accepted]
    );
}

// Escrows.

/// A remote copy of a remote escrowed event that adds nothing leaves it as it was: remote.
#[test]
fn a_second_remote_copy_of_a_waiting_event_leaves_it_remote() {
    let icp = incept(&terms()).unwrap();
    let ixn = signed(
        interact(icp.pre(), 1, icp.said(), vec![]).unwrap(),
        &signer(1),
    );
    let mut log = Log::new();
    for _ in 0..2 {
        assert_eq!(
            log.receive(ixn.clone(), Source::Remote).unwrap(),
            Outcome::Escrowed(Escrow::OutOfOrder)
        );
    }
    assert_eq!(log.escrowed().len(), 1);
    assert_eq!(log.escrowed()[0].source, Source::Remote);
}

/// After the caller keeps escrowed messages, a copy of one still finds and joins it.
#[test]
fn a_kept_escrowed_event_is_joined_by_its_local_copy() {
    let icp = incept(&terms()).unwrap();
    let ixn = signed(
        interact(icp.pre(), 1, icp.said(), vec![]).unwrap(),
        &signer(1),
    );
    let mut log = Log::new();
    log.receive(ixn.clone(), Source::Remote).unwrap();
    log.retain_escrowed(|_| true);
    assert_eq!(log.escrowed().len(), 1);
    assert_eq!(
        log.receive(ixn, Source::Local).unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    assert_eq!(log.escrowed().len(), 1);
    assert_eq!(log.escrowed()[0].source, Source::Local);
}

/// The sweep tries in full an escrowed event that waits for something other than the event
/// before it. After a recovery shortens the log, an event that waited for its witnesses now
/// waits for the event before it, and says so.
#[test]
fn a_waiting_event_cut_off_by_a_recovery_waits_for_the_event_before_it() {
    let icp = incept(&Inception {
        witnesses: vec![witness(1).public_key()],
        witness_threshold: 1,
        ..terms()
    })
    .unwrap();
    let receipted = |event: &Event, by: u8| Message {
        witness_signatures: vec![witness(1).sign_indexed(&event.raw, 0)],
        ..signed(event.clone(), &signer(by))
    };
    let mut log = Log::new();
    log.process(receipted(&icp, 1)).unwrap();
    let mut prior = icp.clone();
    for sn in 1..=2 {
        let ixn = interact(icp.pre(), sn, prior.said(), vec![]).unwrap();
        assert_eq!(log.process(receipted(&ixn, 1)).unwrap(), Outcome::Accepted);
        prior = ixn;
    }
    let ixn3 = interact(icp.pre(), 3, prior.said(), vec![]).unwrap();
    assert_eq!(
        log.receive(signed(ixn3, &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    let rot = rotate(&Rotation {
        witness_threshold: 1,
        ..rotation_terms(&icp)
    })
    .unwrap();
    assert_eq!(
        log.process(receipted(&rot, 2)).unwrap(),
        Outcome::Recovered(2)
    );
    assert_eq!(log.escrowed().len(), 1);
    assert_eq!(log.escrowed()[0].reason, Escrow::OutOfOrder);
}

/// A remote event of the validator's own identifier that waited for the event before it is
/// tried in full by the sweep, and then waits for a local copy.
#[test]
fn a_remote_waiting_event_of_an_own_identifier_turns_to_wait_for_a_local_copy() {
    let icp = incept(&terms()).unwrap();
    let ixn2 = interact(icp.pre(), 2, icp.said(), vec![]).unwrap();
    let mut log = Log::new();
    log.receive(signed(ixn2, &signer(1)), Source::Remote)
        .unwrap();
    log.own(icp.pre());
    log.process_local(signed(icp, &signer(1))).unwrap();
    assert_eq!(log.escrowed().len(), 1);
    assert_eq!(log.escrowed()[0].reason, Escrow::Misfit);
}

/// The sweep skips, without the full check, an event whose log in memory is still too short;
/// the full check would make room in memory and read that log back.
#[test]
fn a_sweep_leaves_in_memory_the_log_of_an_event_that_still_waits() {
    let mut stored = through(1);
    let y = incept(&terms()).unwrap();
    take(&mut stored, signed(y.clone(), &signer(1)));
    let y2 = interact(y.pre(), 2, y.said(), vec![]).unwrap();
    let outcome = stored
        .update(|log| log.receive(signed(y2, &signer(1)), Source::Remote))
        .unwrap()
        .unwrap();
    assert_eq!(outcome, Outcome::Escrowed(Escrow::OutOfOrder));
    let before = stored.kel(y.pre()).unwrap();
    take(&mut stored, signed(sealer(vec![]), &signer(11)));
    assert!(Arc::ptr_eq(&before, &stored.kel(y.pre()).unwrap()));
}

/// The sweep looks at the latest event of a log out of memory, and leaves the log there where
/// the waiting event does not follow it.
#[test]
fn a_sweep_leaves_in_the_store_the_log_of_an_event_that_still_waits() {
    let mut stored = through(1);
    let a = incept(&terms()).unwrap();
    let b = sealer(vec![]);
    take(&mut stored, signed(a.clone(), &signer(1)));
    take(&mut stored, signed(b.clone(), &signer(11)));
    let a2 = interact(a.pre(), 2, a.said(), vec![]).unwrap();
    stored
        .update(|log| log.receive(signed(a2, &signer(1)), Source::Remote))
        .unwrap()
        .unwrap();
    // The event of the second drops the first from memory, and the sweep does not bring it back.
    let b1 = interact(b.pre(), 1, b.said(), vec![]).unwrap();
    take(&mut stored, signed(b1, &signer(11)));
    assert_eq!(stored.escrowed().len(), 1);
    assert_eq!(stored.in_memory(), 1);
}

// Logs in memory.

/// The log changed least recently leaves memory first: an acceptance counts as a change.
#[test]
fn the_log_accepted_into_least_recently_leaves_memory_first() {
    let [first, second] = by_name();
    let mut stored = through(1);
    take(&mut stored, signed(second.clone(), &signer_of(&second)));
    take(&mut stored, signed(first.clone(), &signer_of(&first)));
    let before = stored.kel(first.pre()).unwrap();
    take(&mut stored, signed(third(), &signer(21)));
    assert!(Arc::ptr_eq(&before, &stored.kel(first.pre()).unwrap()));
}

/// A receipt counts as a change too.
#[test]
fn the_log_receipted_most_recently_stays_in_memory() {
    let [first, second] = by_name();
    let mut stored = through(1);
    take(&mut stored, signed(first.clone(), &signer_of(&first)));
    take(&mut stored, signed(second.clone(), &signer_of(&second)));
    let mut message = receipt_of(&first);
    message.receipts = vec![outside_receipt(&first)];
    assert_eq!(take(&mut stored, message), Outcome::Receipted(1));
    let before = stored.kel(first.pre()).unwrap();
    take(&mut stored, signed(third(), &signer(21)));
    assert!(Arc::ptr_eq(&before, &stored.kel(first.pre()).unwrap()));
}

/// A log that reads through its store knows the identifiers the store held when it opened and
/// those it took since; it does not read back a log another writer put in the store, and takes
/// that identifier's inception as new.
#[test]
fn a_log_that_reads_through_its_store_brings_back_only_logs_it_knows() {
    let shared = Shared::new(Memory::new());
    let mut log = Log::open_through(&shared, 4).unwrap();
    let a = incept(&terms()).unwrap();
    let mut other = Stored::new(Log::new(), shared.clone()).unwrap();
    for message in [
        signed(a.clone(), &signer(1)),
        signed(interact(a.pre(), 1, a.said(), vec![]).unwrap(), &signer(1)),
    ] {
        other.update(|log| log.process(message)).unwrap().unwrap();
    }
    assert_eq!(
        log.process(signed(a, &signer(1))).unwrap(),
        Outcome::Accepted
    );
}

/// A log's debug output shows the logs it holds.
#[test]
fn a_logs_debug_output_shows_the_logs_it_holds() {
    let icp = incept(&terms()).unwrap();
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    stored
        .update(|log| log.process(signed(icp.clone(), &signer(1))))
        .unwrap()
        .unwrap();
    let (_, store) = stored.into_parts();
    let log = Log::open(&store).unwrap();
    let shown = format!("{log:?}");
    assert!(shown.contains("Kels"), "{shown}");
    assert!(shown.contains(icp.pre()), "{shown}");
}

// Forks.

/// A fork that comes again is recorded once.
#[test]
fn a_fork_that_comes_twice_is_recorded_once() {
    let (mut log, icp) = started();
    let one = interact(icp.pre(), 1, icp.said(), vec![json!({"d": icp.said()})]).unwrap();
    let two = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    log.process(signed(one, &signer(1))).unwrap();
    for _ in 0..2 {
        assert_eq!(
            log.process(signed(two.clone(), &signer(1))).unwrap(),
            Outcome::Duplicitous
        );
    }
    assert_eq!(log.kel(icp.pre()).unwrap().forks().unwrap().len(), 1);
}

// Receipts.

/// A receipt that carries a controller signature that verifies is taken.
#[test]
fn a_receipt_with_a_controller_signature_that_verifies_is_taken() {
    let (mut log, icp) = started();
    let mut message = receipt_of(&icp);
    message.signatures = vec![signer(1).sign_indexed(&icp.raw, 0)];
    assert_eq!(log.process(message).unwrap(), Outcome::Receipted(0));
}

/// A witness's indexed receipt is held back only where that witness already receipted by key,
/// not where some other key did.
#[test]
fn a_witness_receipt_is_added_beside_another_keys_receipt() {
    let icp = incept(&Inception {
        witnesses: vec![witness(1).public_key(), witness(3).public_key()],
        witness_threshold: 1,
        ..terms()
    })
    .unwrap();
    let mut log = Log::new();
    let message = Message {
        witness_signatures: vec![witness(1).sign_indexed(&icp.raw, 0)],
        ..signed(icp.clone(), &signer(1))
    };
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    let mut other = receipt_of(&icp);
    other.receipts = vec![outside_receipt(&icp)];
    assert_eq!(log.process(other).unwrap(), Outcome::Receipted(1));
    let mut indexed = receipt_of(&icp);
    indexed.witness_signatures = vec![witness(3).sign_indexed(&icp.raw, 1)];
    assert_eq!(log.process(indexed).unwrap(), Outcome::Receipted(1));
}

/// A receipt that adds to an event is written to the store.
#[test]
fn a_receipt_that_adds_to_an_event_is_stored() {
    let icp = incept(&terms()).unwrap();
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    stored
        .update(|log| log.process(signed(icp.clone(), &signer(1))))
        .unwrap()
        .unwrap();
    let mut message = receipt_of(&icp);
    message.receipts = vec![outside_receipt(&icp)];
    assert_eq!(
        stored.update(|log| log.process(message)).unwrap().unwrap(),
        Outcome::Receipted(1)
    );
    let (_, store) = stored.into_parts();
    let log = Log::open(&store).unwrap();
    let kel = log.kel(icp.pre()).unwrap();
    assert_eq!(kel.message_at(0).unwrap().unwrap().receipts.len(), 1);
}

/// How many receipts by key the log holds for the event at 0 of `pre`.
fn receipts_held(log: &Log, pre: &str) -> usize {
    log.kel(pre)
        .unwrap()
        .message_at(0)
        .unwrap()
        .unwrap()
        .receipts
        .len()
}

/// A receipt part of which waits keeps what verified; one part of which is refused keeps
/// nothing. Each holds for an endorsement, a seal source and a seal.
#[test]
fn a_receipt_keeps_what_verified_while_a_part_waits_and_nothing_when_a_part_is_refused() {
    let other = sealer(vec![]);

    // An endorsement whose endorser's log is not held waits.
    let (mut log, icp) = started();
    let mut message = receipt_of(&icp);
    message.receipts = vec![outside_receipt(&icp)];
    message.endorse(
        other.pre().into(),
        None,
        vec![signer(11).sign_indexed(&icp.raw, 0)],
    );
    assert!(log.process(message).is_err());
    assert_eq!(receipts_held(&log, icp.pre()), 1);

    // An endorsement that names a key its endorser does not have is refused.
    let (mut log, icp) = started();
    log.process(signed(other.clone(), &signer(11))).unwrap();
    let mut message = receipt_of(&icp);
    message.receipts = vec![outside_receipt(&icp)];
    message.endorse(
        other.pre().into(),
        Some((0, other.said().into())),
        vec![signer(11).sign_indexed(&icp.raw, 3)],
    );
    assert!(log.process(message).is_err());
    assert_eq!(receipts_held(&log, icp.pre()), 0);

    // A seal source past the delegator's log waits; one that does not seal the event is refused.
    for (at, waits) in [(5, true), (0, false)] {
        let Delegation {
            mut log,
            delegator,
            approval,
            dip,
        } = delegation();
        log.process(signed(dip.clone(), &signer(40))).unwrap();
        let digest = match waits {
            true => approval.said(),
            false => delegator.said(),
        };
        let message = Message {
            seal_source: Some((at, digest.into())),
            receipts: vec![outside_receipt(&dip)],
            ..receipt_of(&dip)
        };
        assert!(log.process(message).is_err());
        assert_eq!(receipts_held(&log, dip.pre()), usize::from(waits));
    }

    // A seal by a log not held waits; a seal by an event that does not seal the event is refused.
    for waits in [true, false] {
        let (mut log, icp) = started();
        if !waits {
            log.process(signed(other.clone(), &signer(11))).unwrap();
        }
        let mut message = receipt_of(&icp);
        message.receipts = vec![outside_receipt(&icp)];
        message.seals = vec![Seal::Event {
            i: other.pre().into(),
            s: 0,
            d: other.said().into(),
        }];
        assert!(log.process(message).is_err());
        assert_eq!(receipts_held(&log, icp.pre()), usize::from(waits));
    }
}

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

// The store.

/// The place among all acceptances that an event stored under `pre` at `first_seen` was given.
fn stored_order(store: &dyn Store, pre: &str, first_seen: u128) -> serde_json::Value {
    let value = store
        .get("kel.event", &kept::key(&[pre, &kept::number(first_seen)]))
        .unwrap()
        .unwrap();
    kept::unpack(&value).unwrap().0["order"].clone()
}

/// A log opened from a store, whole or reading through it, gives its next acceptance the place
/// after the last one stored.
#[test]
fn a_reopened_log_places_its_next_acceptance_after_the_stored_ones() {
    let icp = incept(&terms()).unwrap();
    let ixn1 = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let ixn2 = interact(icp.pre(), 2, ixn1.said(), vec![]).unwrap();
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    for event in [&icp, &ixn1] {
        stored
            .update(|log| log.process(signed(event.clone(), &signer(1))))
            .unwrap()
            .unwrap();
    }
    let (_, store) = stored.into_parts();
    assert_eq!(stored_order(&store, icp.pre(), 1), json!(1));

    let mut whole = Stored::open(store.clone(), |s| Log::open(s)).unwrap();
    let next = signed(ixn2.clone(), &signer(1));
    whole.update(|log| log.process(next)).unwrap().unwrap();
    assert_eq!(stored_order(whole.store(), icp.pre(), 2), json!(2));

    let mut read = Stored::open(store, |s| Log::open_through(s, 4)).unwrap();
    let next = signed(ixn2, &signer(1));
    read.update(|log| log.process(next)).unwrap().unwrap();
    assert_eq!(stored_order(read.store(), icp.pre(), 2), json!(2));
}

/// A store that holds a superseded event at another first-seen number than the log gives it is
/// refused, though the event's digest is among those superseded.
#[test]
fn a_store_that_moves_a_superseded_event_is_refused() {
    let icp = incept(&terms()).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let rot = rotate(&rotation_terms(&icp)).unwrap();
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    for (event, by, expected) in [
        (&icp, 1, Outcome::Accepted),
        (&ixn, 1, Outcome::Accepted),
        (&rot, 2, Outcome::Recovered(1)),
    ] {
        let message = signed(event.clone(), &signer(by));
        assert_eq!(
            stored.update(|log| log.process(message)).unwrap().unwrap(),
            expected
        );
    }
    let (_, mut store) = stored.into_parts();
    assert!(Log::open(&store).is_ok());
    let from = kept::key(&[icp.pre(), &kept::number(1)]);
    let value = store.get("kel.event", &from).unwrap().unwrap();
    store
        .apply(&[
            Change::delete("kel.event", from),
            Change::put(
                "kel.event",
                kept::key(&[icp.pre(), &kept::number(7)]),
                value,
            ),
        ])
        .unwrap();
    let refused = Log::open(&store).unwrap_err();
    assert!(
        refused.0.contains("at the first-seen number 7"),
        "{refused}"
    );
}

/// A log read back from its store counts its registrars' ledger records as the log does.
#[test]
fn a_log_backed_by_registrars_is_read_back_through_its_store() {
    let block = registrar::describe(vec![("ledger", json!("example-ledger"))]).unwrap();
    let block = block["d"].as_str().unwrap().to_string();
    let r0 = witness(0).public_key();
    let icp = incept_as(
        &Inception {
            data: vec![Seal::backer(&r0, &block).unwrap().to_json()],
            witnesses: vec![r0.clone()],
            witness_threshold: 1,
            config: vec!["RB".into()],
            ..terms()
        },
        Format::v2(Kind::Json),
    )
    .unwrap();
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    let outcome = stored
        .update(|log| {
            log.anchored_on_ledger(icp.pre(), icp.said(), &r0).unwrap();
            log.receive(signed(icp.clone(), &signer(1)), Source::Remote)
        })
        .unwrap()
        .unwrap();
    assert_eq!(outcome, Outcome::Accepted);
    let (_, store) = stored.into_parts();
    let log = Log::open_through(&store, 1).unwrap();
    assert!(log.kel(icp.pre()).is_some());
}

/// The stored log of two identifiers, each of whose events its own controller endorsed.
fn self_endorsed_store() -> (Memory, [Event; 2]) {
    let events = [incept(&terms()).unwrap(), sealer(vec![])];
    let mut stored = Stored::new(Log::new(), Memory::new()).unwrap();
    for event in &events {
        let by = signer_of(event);
        let mut message = signed(event.clone(), &by);
        message.endorse(
            event.pre().into(),
            None,
            vec![by.sign_indexed(&event.raw, 0)],
        );
        stored.update(|log| log.process(message)).unwrap().unwrap();
        assert_eq!(
            stored
                .kel(event.pre())
                .unwrap()
                .endorsements_at(0)
                .unwrap()
                .len(),
            1
        );
    }
    let (_, store) = stored.into_parts();
    (store, events)
}

/// A log read back from its store keeps every endorsement the store holds, whatever the escrow
/// limit: an endorsement that waits for its endorser's log (here the log being read back) was
/// verified when it was taken, so the limit on escrow does not apply to it.
#[test]
fn a_log_read_back_from_its_store_keeps_its_endorsements_whatever_the_escrow_limit() {
    let (store, events) = self_endorsed_store();
    let mut log = Log::open_through(&store, 1).unwrap();
    log.escrow_limit = 0;
    // One log is in memory, as it was read when the log opened; the other is read back now.
    for event in &events {
        assert_eq!(
            log.kel(event.pre())
                .unwrap()
                .endorsements_at(0)
                .unwrap()
                .len(),
            1
        );
    }
    assert_eq!(log.escrow_limit, 0);
}

/// The same for a log loaded whole from its store.
#[test]
fn a_log_loaded_from_its_store_keeps_its_endorsements_whatever_the_escrow_limit() {
    let (store, events) = self_endorsed_store();
    let mut log = Log::new();
    log.escrow_limit = 0;
    log.load(&store).unwrap();
    for event in &events {
        assert_eq!(
            log.kel(event.pre())
                .unwrap()
                .endorsements_at(0)
                .unwrap()
                .len(),
            1
        );
    }
    // The limit holds again once the store is taken in.
    assert_eq!(log.escrow_limit, 0);
    assert!(log.escrowed().is_empty());
}

// Mutants of src/kel.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main dd7a51b).
//
// The escrow index (`Escrows::keys`) is read only by `Escrows::position`, as a quick "none held":
// a key the index holds sends `position` to the full scan, which finds the same message. Each
// mutant below leaves the index holding every key held and maybe more, so no answer changes.
// - 153:9 `Escrows::forget` with `()`: the index keeps keys no longer held; the scan still finds nothing for them.
// - 155:20 `-=` with `+=`: the count never falls to zero, so the key stays; as above.
// - 155:20 `-=` with `/=`: the count stays as it was, so the key stays; as above.
// - 156:23 `==` with `!=`: `forget` is called only for a key event (from `join_escrowed`), and the
//   escrow holds at most one copy of a key event, joining a second into it; so a count is 1 when
//   forgotten, the key stays with a count of 0, and the next push raises it to 1 again.
//
// - 600:26 `>` with `<` in `Log::bring`: the test then reads `!known.contains(pre)` alone. It differs
//   only in a log read back inside another (depth above 0), where `known` holds just the identifiers
//   that log accepted, all of them in `held` (its limit is `usize::MAX`), so `bring` has already
//   returned at its first line.
// - 1068:21 guard `through.is_none()` with `false` in `Log::still_out_of_order`: it changes only a
//   log with no store, where the event then gets the full check, and `take` there has no side effect
//   (`trim` and `bring` return at once) and gives the same `OutOfOrder` wait.
// - 1140:72 `<` with `<=` in `Log::take` (rule A0): `latest == sn` cannot hold here, as `over` is the
//   interaction at `sn`, so the latest establishment event is before it.
// - 1696:26 `>` with `>=` in `later`: equal places in one delegator event mean one seal, which names
//   one digest; two different rotations at one sequence number cannot both be anchored by it, and the
//   same rotation is a duplicate, handled before `later` is called.
// - 1698:12 `>` with `>=` in `later`: two anchors at one sequence number of the delegator's log with
//   different digests mean the older one's event left the log, which only a recovery does, so it is
//   among the superseded and `disputed` already makes the answer true.
// - 2267:35 `+=` with `*=` in `Log::open_through`: the tick then stays 0 while the log opens. Logs are
//   opened in identifier order, so equal ticks (ties broken by identifier) rank them as the rising
//   tick does; a log changed later ranks above them either way; and a log brought back from the store
//   (no tick) is one dropped earlier, so its identifier is below that of every opened log still in
//   memory unchanged, which is where the tie-break puts it.
// - 2319:33 `||` with `&&` in `Log::read_back_with_order`: it differs only for a loop of delegators,
//   which only forged records can make (a delegator is named in the delegate's inception, of which the
//   delegate's identifier is the digest). The mutant walks the loop once more and stops, and its first
//   read-back is the same call as the real code's, which fails because the forged log does not verify;
//   so the same error is given.
