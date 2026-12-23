//! Test plan section 4, adversarial protocol scenarios, for key event logs:
//! 4.1 duplicity, 4.2 replay, 4.3 stale keys, 4.4 thresholds and 4.7
//! witnesses. Each test plays one attack through as a sequence of steps. It
//! ends with the attack refused (the message is not accepted and the state is
//! as it was) or recorded as evidence (the duplicity is kept and reported, and
//! the version first seen stays).
//!
//! The services' side of 4.1 and 4.2 is in `openkeri-serve/tests/attacks_kel.rs`.

use openkeri::acdc::{credential, Terms};
use openkeri::cesr::{Indexed, IndexedSignature};
use openkeri::endpoint::{Endpoints, Outcome as Took};
use openkeri::event::{
    incept, interact, receipt, rotate, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Escrow, KeyState, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::routed::{self, Checked, Exchanges, Heading};
use openkeri::said::Sad;
use openkeri::store::{Memory, Stored};
use openkeri::tel::{self, Registries, Status};
use openkeri::threshold::Threshold;
use openkeri::verify;
use openkeri::watch::{self, Evidence, Juror, Verdict, Watcher};
use openkeri::witness::{self, Witness, Witnessed};
use serde_json::{json, Value};

const T0: &str = "2026-12-06T10:00:00.000000+00:00";
const T1: &str = "2026-12-06T10:00:01.000000+00:00";
const T2: &str = "2026-12-06T10:00:02.000000+00:00";
const T9: &str = "2026-12-06T10:00:09.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn wit(n: u8) -> String {
    witness_key(n).public_key()
}

fn commit(n: u8) -> String {
    key_digest(&signer(n).public_key())
}

/// `event` signed by key `n` at index 0.
fn signed(event: Event, n: u8) -> Message {
    let signature = signer(n).sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// `event` signed by each key `n` at its index, in both lists.
fn signed_at(event: &Event, by: &[(u8, u32)]) -> Message {
    let signatures = by
        .iter()
        .map(|(n, i)| signer(*n).sign_indexed(&event.raw, *i))
        .collect();
    Message::new(event.clone(), signatures)
}

/// Adds the indexed receipts of witnesses `n`, each at the place given.
fn witnessed(mut message: Message, by: &[(u8, u32)]) -> Message {
    for (n, i) in by {
        let signature = witness_key(*n).sign_indexed(&message.event.raw, *i);
        message.witness_signatures.push(signature);
    }
    message
}

/// Adds a receipt couple: the key and its signature, with no place in any list.
fn with_couple(mut message: Message, by: &Signer) -> Message {
    let signature = by.sign(&message.event.raw);
    message.receipts.push((by.public_key(), signature));
    message
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, words: &str) {
    let error = result.unwrap_err();
    assert!(error.0.contains(words), "expected '{words}': {error}");
}

fn receipt_of(witnessed: Witnessed) -> Message {
    match witnessed {
        Witnessed::Receipt(receipt) => *receipt,
        other => panic!("no receipt: {other:?}"),
    }
}

/// An identifier with key `base`, next key `base + 1`, and witnesses `witnesses` under `tally`.
fn terms(base: u8, witnesses: &[u8], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses.iter().map(|n| wit(*n)).collect(),
        witness_threshold: tally,
        ..Inception::single(&signer(base).public_key(), &commit(base + 1))
    }
}

/// A rotation of a one-key identifier to key `to`, committing to key `to + 1`.
fn rotation(pre: &str, sn: u128, prior: &str, to: u8) -> Rotation {
    Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![signer(to).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![commit(to + 1)],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

fn heading<'a>(by: &'a Event, dt: &'a str, route: &'a str) -> Heading<'a> {
    Heading {
        sender: by.pre(),
        dt,
        route,
    }
}

/// `event` signed by key `n` of `by`, naming the establishment event of `by` at `at`.
fn sign_as(event: Event, n: u8, by: &Event, at: u128, said: &str) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.endorse(
        by.pre().to_string(),
        Some((at, said.to_string())),
        vec![signer(n).sign_indexed(&event.raw, 0)],
    );
    message
}

/// What a log shows of one identifier: its key state, every event it replays in order with its
/// attachments, and its forks. A refused attack leaves all of it as it was.
fn snapshot(log: &Log, pre: &str) -> (Option<KeyState>, Vec<String>, Vec<String>) {
    let Some(kel) = log.kel(pre) else {
        return (None, vec![], vec![]);
    };
    let replay = kel
        .replay_messages(0)
        .map(Result::unwrap)
        .collect::<Vec<_>>()
        .iter()
        .map(|m| m.encode().unwrap())
        .collect();
    let forks = kel
        .forks()
        .unwrap()
        .iter()
        .map(|m| m.encode().unwrap())
        .collect();
    (kel.state().cloned(), replay, forks)
}

/// Witnesses `0..n`, each holding the inception of `terms(1, ..)`, and that inception with
/// every witness's receipt.
fn pool_of(n: u8, tally: u64) -> (Vec<Witness>, Event, Message) {
    let mut pool: Vec<Witness> = (0..n)
        .map(|w| Witness::new(witness_key(w)).unwrap())
        .collect();
    let places: Vec<u8> = (0..n).collect();
    let icp = incept(&terms(1, &places, tally)).unwrap();
    let mut inception = signed(icp.clone(), 1);
    for w in &mut pool {
        let receipt = receipt_of(w.witness(signed(icp.clone(), 1), Source::Local).unwrap());
        inception
            .witness_signatures
            .extend(receipt.witness_signatures);
    }
    (pool, icp, inception)
}

// ---- 4.1 duplicity ----

#[test]
fn duplicity_an_immune_tally_lets_only_the_first_version_gather_its_receipts() {
    // Three witnesses and a tally of two: at most one version of an event can gather two
    // receipts, since each witness receipts only the first version it sees.
    let (mut pool, icp, inception) = pool_of(3, 2);
    let pre = icp.pre().to_string();
    let mut validator = Log::new();
    assert_eq!(validator.process(inception).unwrap(), Outcome::Accepted);

    // The controller signs two versions of its next event.
    let a = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let b = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();

    // Step 1: it shows `a` to witness 0 and `b` to witness 1. Each receipts what it saw first.
    let a_by_0 = receipt_of(
        pool[0]
            .witness(signed(a.clone(), 1), Source::Local)
            .unwrap(),
    );
    let b_by_1 = receipt_of(
        pool[1]
            .witness(signed(b.clone(), 1), Source::Local)
            .unwrap(),
    );

    // Step 2: it shows each the other version. Neither receipts it.
    assert_eq!(
        pool[0]
            .witness(signed(b.clone(), 1), Source::Local)
            .unwrap(),
        Witnessed::Discarded
    );
    assert_eq!(
        pool[1]
            .witness(signed(a.clone(), 1), Source::Local)
            .unwrap(),
        Witnessed::Discarded
    );

    // Step 3: it passes each witness the other's receipt. A receipt of another version is
    // discarded, and the tally of the version held stays at one.
    refused(pool[0].receipt(b_by_1.clone()), "another version");
    refused(pool[1].receipt(a_by_0.clone()), "another version");
    assert_eq!(
        witness::tally(&pool[0].log, &pre, 1)
            .unwrap()
            .unwrap()
            .receipts,
        1
    );
    assert_eq!(
        witness::tally(&pool[1].log, &pre, 1)
            .unwrap()
            .unwrap()
            .receipts,
        1
    );

    // Step 4: the third witness is shown `a` first, then `b`.
    let a_by_2 = receipt_of(
        pool[2]
            .witness(signed(a.clone(), 1), Source::Local)
            .unwrap(),
    );
    assert_eq!(
        pool[2]
            .witness(signed(b.clone(), 1), Source::Local)
            .unwrap(),
        Witnessed::Discarded
    );
    assert_eq!(pool[0].receipt(a_by_2.clone()).unwrap(), 1);

    // Each witness holds and gives only the version it saw first.
    for (w, first, other) in [(0, &a, &b), (1, &b, &a), (2, &a, &b)] {
        let kel = pool[w].log.kel(&pre).unwrap();
        assert_eq!(kel.event_at(1).unwrap().unwrap().said(), first.said());
        assert!(kel
            .messages()
            .map(Result::unwrap)
            .all(|m| m.event.said() != other.said()));
        assert_eq!(
            pool[w].receipts(&pre, 1).unwrap().unwrap().event.said(),
            first.said()
        );
    }

    // Step 5: a validator is shown `b` with the one receipt it could gather. It is refused, as
    // it lacks a receipt, and nothing changes.
    let before = snapshot(&validator, &pre);
    let mut shown_b = signed(b.clone(), 1);
    shown_b.witness_signatures = b_by_1.witness_signatures.clone();
    refused(
        validator.process(shown_b.clone()),
        "needs 2 witness receipts",
    );
    assert_eq!(snapshot(&validator, &pre), before);

    // Step 6: `a` with the receipts of witnesses 0 and 2 is accepted. `b` is still refused, and
    // is no fork: it was never valid.
    let mut shown_a = signed(a.clone(), 1);
    shown_a.witness_signatures = a_by_0.witness_signatures.clone();
    shown_a
        .witness_signatures
        .extend(a_by_2.witness_signatures.clone());
    assert_eq!(validator.process(shown_a).unwrap(), Outcome::Accepted);
    let before = snapshot(&validator, &pre);
    refused(
        validator.process(shown_b.clone()),
        "needs 2 witness receipts",
    );
    // Witness 1's receipt of `b`, sent alone, names an event the log does not hold there.
    refused(validator.process(b_by_1.clone()), "does not hold");
    assert_eq!(snapshot(&validator, &pre), before);
    assert!(!validator.kel(&pre).unwrap().is_duplicitous());
}

#[test]
fn duplicity_with_a_tally_of_one_both_versions_are_valid_and_kept_as_evidence() {
    // Two witnesses and a tally of one: a controller can gather one receipt for each of two
    // versions. That is duplicity, and whoever sees both records it.
    let (mut pool, icp, inception) = pool_of(2, 1);
    let pre = icp.pre().to_string();
    let a = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let b = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    let a_by_0 = receipt_of(
        pool[0]
            .witness(signed(a.clone(), 1), Source::Local)
            .unwrap(),
    );
    let b_by_1 = receipt_of(
        pool[1]
            .witness(signed(b.clone(), 1), Source::Local)
            .unwrap(),
    );
    let mut shown_a = signed(a.clone(), 1);
    shown_a.witness_signatures = a_by_0.witness_signatures.clone();
    let mut shown_b = signed(b.clone(), 1);
    shown_b.witness_signatures = b_by_1.witness_signatures.clone();

    // Two validators, each shown the two versions in the other order. Each keeps the version
    // it saw first, records the other as a fork, and replays only the first.
    for (first, second, late) in [(&shown_a, &shown_b, &b_by_1), (&shown_b, &shown_a, &a_by_0)] {
        let mut validator = Log::new();
        validator.process(inception.clone()).unwrap();
        assert_eq!(validator.process(first.clone()).unwrap(), Outcome::Accepted);
        let state = validator.kel(&pre).unwrap().state().cloned();
        assert_eq!(
            validator.process(second.clone()).unwrap(),
            Outcome::Duplicitous
        );
        // The same fork again is recorded once.
        assert_eq!(
            validator.process(second.clone()).unwrap(),
            Outcome::Duplicitous
        );
        let kel = validator.kel(&pre).unwrap();
        assert!(kel.is_duplicitous());
        assert_eq!(kel.forks().unwrap().len(), 1);
        assert_eq!(kel.forks().unwrap()[0].event.said(), second.event.said());
        assert_eq!(kel.state().cloned(), state);
        assert_eq!(kel.event_at(1).unwrap().unwrap().said(), first.event.said());
        let replayed: Vec<String> = kel
            .replay_messages(0)
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .iter()
            .map(|m| m.event.said().to_string())
            .collect();
        assert_eq!(replayed, [icp.said(), first.event.said()]);
        // A witness's receipt of the fork does not join the version held.
        refused(validator.process(late.clone()), "does not hold");
        assert_eq!(validator.kel(&pre).unwrap().forks().unwrap().len(), 1);
    }

    // A watcher that sees both keeps the pair as evidence. A judge that holds only the
    // inception finds the fork for itself.
    let mut watcher = Watcher::new();
    watcher.see(inception.clone()).unwrap();
    watcher.see(shown_a.clone()).unwrap();
    assert_eq!(watcher.see(shown_b.clone()).unwrap(), Outcome::Duplicitous);
    let evidence = watcher.juror.evidence(&pre).unwrap()[0].clone();
    assert_eq!(evidence.held.event.said(), a.said());
    assert_eq!(evidence.other.event.said(), b.said());
    let mut judge = Log::new();
    judge.process(inception.clone()).unwrap();
    assert_eq!(
        watch::judge(&judge, &evidence),
        Verdict::Duplicitous { sn: 1 }
    );

    // A juror keeps any verified receipt of the other version, a watcher's as well as a
    // witness's: it records who saw it. A receipt by a key that is not a witness makes nothing
    // valid: the other version with only such a receipt proves nothing to a judge.
    let mut juror = Juror::new();
    juror.examine(&watcher.log).unwrap();
    let unreceipted = Message::new(receipt(&pre, 1, b.said()).unwrap(), vec![]);
    let stranger = (wit(9), witness_key(9).sign(&b.raw));
    let forged = Message {
        receipts: vec![stranger.clone()],
        ..unreceipted.clone()
    };
    assert_eq!(juror.receipt(&forged, &watcher.log).unwrap(), 1);
    let strangers_only = Evidence {
        other: Message {
            witness_signatures: vec![],
            receipts: vec![stranger],
            ..shown_b.clone()
        },
        ..evidence.clone()
    };
    match watch::judge(&judge, &strangers_only) {
        Verdict::Unproven(why) => assert!(why.contains("waits"), "{why}"),
        other => panic!("{other:?}"),
    }
    let by_witness = Message {
        receipts: vec![(wit(1), witness_key(1).sign(&b.raw))],
        ..unreceipted
    };
    assert_eq!(juror.receipt(&by_witness, &watcher.log).unwrap(), 1);
}

#[test]
fn duplicity_a_witness_that_discarded_a_version_opens_again_from_its_store() {
    // A witness as a service opens it: from its store, new or not, with nothing written until
    // the first request.
    let open = |store: Memory| Stored::open(store, |s| Witness::open(witness_key(0), s));
    let mut stored = open(Memory::new()).unwrap();
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let a = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let b = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    let mut witness = |event: &Event| {
        stored
            .update(|w| w.witness(signed(event.clone(), 1), Source::Local))
            .unwrap()
            .unwrap()
    };
    receipt_of(witness(&icp));
    receipt_of(witness(&a));
    // The controller shows it a second version, which it discards and keeps as a fork.
    assert_eq!(witness(&b), Witnessed::Discarded);

    // Stopped and opened again, it still holds `a`, keeps `b` as evidence, and still discards
    // `b`. A witness that could not open again would serve nothing at all.
    let (_, store) = stored.into_parts();
    let mut stored = open(store).unwrap();
    let kel = stored.log.kel(&pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), a.said());
    assert_eq!(kel.forks().unwrap()[0].event.said(), b.said());
    assert_eq!(
        stored
            .update(|w| w.witness(signed(b.clone(), 1), Source::Local))
            .unwrap()
            .unwrap(),
        Witnessed::Discarded
    );
    // A remote copy of an event it witnesses still waits for a local one.
    let c = interact(&pre, 2, a.said(), vec![]).unwrap();
    assert_eq!(
        stored
            .update(|w| w.witness(signed(c.clone(), 1), Source::Remote))
            .unwrap()
            .unwrap(),
        Witnessed::Waits(Escrow::Misfit)
    );
    let (_, store) = stored.into_parts();
    let through = Witness::open_through(witness_key(0), &store, 1).unwrap();
    assert_eq!(through.log.kel(&pre).unwrap().forks().unwrap().len(), 1);
}

// ---- 4.2 replay ----

/// An identifier with one witness, and a log that holds its inception, an interaction, a
/// rotation and another interaction, each receipted: the messages as sent, and the log.
fn witnessed_history() -> (Vec<Message>, Log) {
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let rot = rotate(&Rotation {
        witness_threshold: 1,
        ..rotation(&pre, 2, ixn.said(), 2)
    })
    .unwrap();
    let later = interact(&pre, 3, rot.said(), vec![]).unwrap();
    let sent = vec![
        witnessed(signed(icp, 1), &[(0, 0)]),
        witnessed(signed(ixn, 1), &[(0, 0)]),
        witnessed(signed(rot, 2), &[(0, 0)]),
        witnessed(signed(later, 2), &[(0, 0)]),
    ];
    let mut log = Log::new();
    for message in &sent {
        assert_eq!(log.process(message.clone()).unwrap(), Outcome::Accepted);
    }
    (sent, log)
}

#[test]
fn replay_old_events_and_receipts_in_order_and_out_of_order_change_nothing() {
    let (sent, mut log) = witnessed_history();
    let pre = sent[0].event.pre().to_string();
    let before = snapshot(&log, &pre);

    // Step 1: every event again, in order, then newest first. Each is a duplicate.
    let mut out_of_order = sent.clone();
    out_of_order.reverse();
    for message in sent.iter().chain(&out_of_order) {
        assert_eq!(log.process(message.clone()).unwrap(), Outcome::Duplicate);
        assert_eq!(
            log.receive(message.clone(), Source::Remote).unwrap(),
            Outcome::Duplicate
        );
    }
    // Step 2: each event again with no attachments.
    for message in &sent {
        assert_eq!(
            log.process(Message::new(message.event.clone(), vec![]))
                .unwrap(),
            Outcome::Duplicate
        );
    }
    // Step 3: each receipt again, as a receipt message, in both orders. Nothing is added.
    let receipts: Vec<Message> = sent
        .iter()
        .map(|m| {
            witness::receipts(&log, &pre, m.event.sn().unwrap())
                .unwrap()
                .unwrap()
        })
        .collect();
    for receipt in receipts.iter().chain(receipts.iter().rev()) {
        assert_eq!(log.process(receipt.clone()).unwrap(), Outcome::Receipted(0));
    }
    // Step 4: the whole log as one stream, again.
    let stream: String = sent.iter().map(|m| m.encode().unwrap()).collect();
    assert!(log
        .process_stream(&stream)
        .unwrap()
        .iter()
        .all(|o| *o == Outcome::Duplicate));

    assert_eq!(snapshot(&log, &pre), before);
    assert!(log.escrowed().is_empty());
    // The first-seen numbers are those of the first acceptance.
    let kel = log.kel(&pre).unwrap();
    let numbers: Vec<u128> = kel
        .replay()
        .map(Result::unwrap)
        .collect::<Vec<_>>()
        .iter()
        .map(|(n, _)| *n)
        .collect();
    assert_eq!(numbers, [0, 1, 2, 3]);
}

#[test]
fn replay_an_older_or_repeated_reply_is_stale_in_any_order() {
    let mut log = Log::new();
    let eid = incept(&terms(40, &[], 0)).unwrap();
    log.process(signed(eid.clone(), 40)).unwrap();
    let cid = incept(&terms(50, &[], 0)).unwrap();
    log.process(signed(cid.clone(), 50)).unwrap();
    let location = |dt: &str, url: &str| {
        let reply =
            Endpoints::location_reply(heading(&eid, dt, ""), eid.pre(), "http", url, Format::V1)
                .unwrap();
        sign_as(reply, 40, &eid, 0, eid.said())
    };
    let role = |dt: &str, allow: bool| {
        let reply = Endpoints::role_reply(
            heading(&cid, dt, ""),
            cid.pre(),
            "mailbox",
            eid.pre(),
            allow,
            Format::V1,
        )
        .unwrap();
        sign_as(reply, 50, &cid, 0, cid.said())
    };
    let urls = |held: &Endpoints| -> Vec<String> {
        held.locations(eid.pre())
            .unwrap()
            .into_iter()
            .map(|e| e.url)
            .collect()
    };
    let stale = |outcome: openkeri::Result<Took>| assert!(matches!(outcome, Ok(Took::Stale(_))));

    // In order: each later reply is taken. The same one again, and an older one, are stale.
    let mut held = Endpoints::new();
    for (dt, at) in [(T0, "http://a.example/"), (T1, "http://b.example/")] {
        assert_eq!(
            held.process(&location(dt, at), &log).unwrap(),
            Took::Accepted
        );
    }
    stale(held.process(&location(T1, "http://b.example/"), &log));
    stale(held.process(&location(T0, "http://a.example/"), &log));
    assert_eq!(urls(&held), ["http://b.example/"]);
    // A grant, its withdrawal, and the grant again: the withdrawal stands.
    assert_eq!(held.process(&role(T0, true), &log).unwrap(), Took::Accepted);
    assert_eq!(
        held.process(&role(T1, false), &log).unwrap(),
        Took::Accepted
    );
    stale(held.process(&role(T0, true), &log));
    assert!(held
        .authorized(cid.pre(), "mailbox", &log)
        .unwrap()
        .is_empty());

    // Out of order: the newest first. The older ones that follow change nothing.
    let mut held = Endpoints::new();
    assert_eq!(
        held.process(&location(T2, "http://c.example/"), &log)
            .unwrap(),
        Took::Accepted
    );
    stale(held.process(&location(T0, "http://a.example/"), &log));
    stale(held.process(&location(T1, "http://b.example/"), &log));
    assert_eq!(urls(&held), ["http://c.example/"]);
    assert_eq!(
        held.process(&role(T1, false), &log).unwrap(),
        Took::Accepted
    );
    stale(held.process(&role(T0, true), &log));
    assert!(held
        .authorized(cid.pre(), "mailbox", &log)
        .unwrap()
        .is_empty());
    // Another value under the same date and key state is not later either.
    stale(held.process(&location(T2, "http://d.example/"), &log));
    assert_eq!(urls(&held), ["http://c.example/"]);
}

/// Two parties with one key each, keys 60 and 70, in one log.
fn two_parties() -> (Log, Event, Event) {
    let mut log = Log::new();
    let a = incept(&terms(60, &[], 0)).unwrap();
    let b = incept(&terms(70, &[], 0)).unwrap();
    log.process(signed(a.clone(), 60)).unwrap();
    log.process(signed(b.clone(), 70)).unwrap();
    (log, a, b)
}

fn say(text: &str) -> Sad {
    json!({ "text": text }).as_object().unwrap().clone()
}

#[test]
fn replay_an_exchange_message_is_not_taken_twice() {
    let (log, a, b) = two_parties();
    // keripy's version 1 chain: an opening message with no prior, then each names the one before.
    let open = routed::exchange(
        heading(&a, T0, "/chat/say"),
        b.pre(),
        None,
        Sad::new(),
        say("hello"),
        Format::V1,
    )
    .unwrap();
    let open = sign_as(open, 60, &a, 0, a.said());
    let answer = routed::exchange(
        heading(&b, T1, "/chat/say"),
        a.pre(),
        Some(("", open.event.said())),
        Sad::new(),
        say("hi"),
        Format::V1,
    )
    .unwrap();
    let answer = sign_as(answer, 70, &b, 0, b.said());

    let mut stored = Stored::new(Exchanges::new(), Memory::new()).unwrap();
    let x = open.event.said().to_string();
    let chain = |held: &Exchanges| -> Vec<String> {
        held.transaction(&x)
            .iter()
            .map(|e| e.said().to_string())
            .collect()
    };
    for message in [&open, &answer] {
        let checked = stored
            .update(|held| held.accept(message, &log))
            .unwrap()
            .unwrap();
        assert!(matches!(checked, Checked::By(_)));
    }
    let both = vec![x.clone(), answer.event.said().to_string()];
    assert_eq!(chain(stored.held_mut()), both);

    // Step 1: the answer again. The transaction no longer ends with the message it follows.
    refused(
        stored.update(|held| held.accept(&answer, &log)).unwrap(),
        "no transaction held ends with",
    );
    // Step 2: the opening message again, then the answer again. The transaction is not opened
    // a second time, so the answer is not taken a second time.
    refused(
        stored.update(|held| held.accept(&open, &log)).unwrap(),
        "already open",
    );
    refused(
        stored.update(|held| held.accept(&answer, &log)).unwrap(),
        "no transaction held ends with",
    );
    assert_eq!(chain(stored.held_mut()), both);

    // Step 3: the store opens again with the transaction as it was.
    let (_, store) = stored.into_parts();
    let opened = Exchanges::open(&store, &log).unwrap();
    assert_eq!(chain(&opened), both);
}

// ---- 4.3 stale keys ----

#[test]
fn stale_keys_sign_nothing_new_in_the_log_and_an_old_version_is_evidence() {
    // Key 1 signs the inception and an interaction; a rotation at 2 retires it for key 2.
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let ixn = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    let rot = rotate(&rotation(&pre, 2, ixn.said(), 2)).unwrap();
    let later = interact(&pre, 3, rot.said(), vec![]).unwrap();
    let mut log = Log::new();
    for (event, by) in [(&icp, 1), (&ixn, 1), (&rot, 2), (&later, 2)] {
        assert_eq!(
            log.process(signed(event.clone(), by)).unwrap(),
            Outcome::Accepted
        );
    }
    let before = snapshot(&log, &pre);

    // An attacker holds key 1, retired by the rotation.
    // Step 1: an interaction at the end of the log, signed by key 1 after the rotation.
    let next = interact(&pre, 4, later.said(), vec![]).unwrap();
    refused(log.process(signed(next, 1)), "does not verify");
    // Step 2: a rotation there, to keys of its own or to key 1 again.
    let seize = rotate(&rotation(&pre, 4, later.said(), 9)).unwrap();
    refused(log.process(signed(seize, 1)), "does not verify");
    let again = rotate(&rotation(&pre, 4, later.said(), 1)).unwrap();
    refused(log.process(signed(again, 1)), "committed");
    // Step 3: an interaction in place of the rotation.
    let over = interact(&pre, 2, ixn.said(), vec![]).unwrap();
    refused(log.process(signed(over, 1)), "holds a rotation");
    assert_eq!(snapshot(&log, &pre), before);

    // Step 4: a second version of the interaction key 1 signed while it was current. It
    // verifies against the key state at its place, so it is duplicity: the version first
    // seen stays and the other is kept as evidence. The specification: "any prior copy of a
    // proper KERL will enable detection and proof of accountable duplicity of that dead
    // exploit."
    let other = interact(&pre, 1, icp.said(), vec![]).unwrap();
    assert_eq!(
        log.process(signed(other.clone(), 1)).unwrap(),
        Outcome::Duplicitous
    );
    let kel = &*log.kel(&pre).unwrap();
    assert_eq!(kel.forks().unwrap()[0].event.said(), other.said());
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), ixn.said());
    assert_eq!(kel.state().cloned(), before.0);

    // The original, signed by key 1 before the rotation, still holds at its own place.
    assert_eq!(log.process(signed(ixn, 1)).unwrap(), Outcome::Duplicate);
    let old = [signer(1).sign_indexed(b"a statement", 0)];
    assert!(verify::signed_at(kel, 1, b"a statement", &old).unwrap());
    assert!(!verify::signed_at(kel, 3, b"a statement", &old).unwrap());
}

#[test]
fn stale_keys_cannot_make_a_reply_later_than_the_current_keys_made() {
    // The controller rotates from key 80 to key 81.
    let mut log = Log::new();
    let icp = incept(&terms(80, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    log.process(signed(icp.clone(), 80)).unwrap();
    let reply = |dt: &str, url: &str| {
        Endpoints::location_reply(heading(&icp, dt, ""), &pre, "http", url, Format::V1).unwrap()
    };
    // Made while key 80 was current.
    let legitimate = sign_as(reply(T0, "http://old.example/"), 80, &icp, 0, icp.said());
    let rot = rotate(&rotation(&pre, 1, icp.said(), 81)).unwrap();
    log.process(signed(rot.clone(), 81)).unwrap();

    // A legitimately old reply, checked at its own establishment event, holds where nothing
    // later is held. The specification's rule for signed updates: "Confirm signature on the
    // Update verifies against indicated key-state under which signature was made", then "IF
    // no Prior THEN accept (always)".
    let mut fresh = Endpoints::new();
    assert_eq!(fresh.process(&legitimate, &log).unwrap(), Took::Accepted);

    // The controller's reply under its current keys is later, whatever its date.
    let current = sign_as(reply(T0, "http://new.example/"), 81, &rot, 1, rot.said());
    let mut held = Endpoints::new();
    assert_eq!(held.process(&current, &log).unwrap(), Took::Accepted);
    assert_eq!(fresh.process(&current, &log).unwrap(), Took::Accepted);

    // The attacker holds key 80.
    for endpoints in [&mut held, &mut fresh] {
        // Step 1: a reply dated later, under the retired key state. It is not later.
        let forged = sign_as(reply(T9, "http://evil.example/"), 80, &icp, 0, icp.said());
        assert!(matches!(
            endpoints.process(&forged, &log).unwrap(),
            Took::Stale(_)
        ));
        // Step 2: the same reply naming the current key state, which key 80 does not hold.
        let claimed = sign_as(reply(T9, "http://evil.example/"), 80, &rot, 1, rot.said());
        assert!(endpoints.process(&claimed, &log).is_err());
        // Step 3: naming the inception as if it were the establishment event at 1.
        let misplaced = sign_as(reply(T9, "http://evil.example/"), 80, &icp, 1, icp.said());
        assert!(endpoints.process(&misplaced, &log).is_err());
        let urls: Vec<String> = endpoints
            .locations(&pre)
            .unwrap()
            .into_iter()
            .map(|e| e.url)
            .collect();
        assert_eq!(urls, ["http://new.example/"]);
    }
}

/// An issuer with key `n` and a registry, in `log` and `registries`.
struct Issuer {
    pre: String,
    registry: String,
    key: u8,
    sn: u128,
    prior: String,
}

impl Issuer {
    fn new(n: u8, log: &mut Log, registries: &mut Registries) -> Self {
        let icp = incept(&terms(n, &[], 0)).unwrap();
        log.process(signed(icp.clone(), n)).unwrap();
        let vcp = tel::registry_incept(icp.pre(), "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")
            .unwrap();
        let mut issuer = Self {
            pre: icp.pre().into(),
            registry: vcp.pre().into(),
            key: n,
            sn: 0,
            prior: icp.said().into(),
        };
        issuer.anchor(&vcp, n, log).unwrap();
        registries.process(vcp, log).unwrap();
        issuer
    }

    /// An interaction that seals `event`, signed by key `by`.
    fn anchor(&mut self, event: &Event, by: u8, log: &mut Log) -> openkeri::Result<Outcome> {
        let ixn = interact(
            &self.pre,
            self.sn + 1,
            &self.prior,
            vec![seal(event.pre(), event.sn().unwrap(), event.said())],
        )
        .unwrap();
        let outcome = log.process(signed(ixn.clone(), by))?;
        self.sn += 1;
        self.prior = ixn.said().into();
        Ok(outcome)
    }

    fn rotate(&mut self, log: &mut Log) {
        let to = self.key + 1;
        let rot = rotate(&rotation(&self.pre, self.sn + 1, &self.prior, to)).unwrap();
        log.process(signed(rot.clone(), to)).unwrap();
        self.key = to;
        self.sn += 1;
        self.prior = rot.said().into();
    }
}

#[test]
fn stale_keys_neither_issue_nor_revoke_a_credential() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(1, &mut log, &mut registries);
    let (by, registry) = (issuer.pre.clone(), issuer.registry.clone());
    let made = |holder: &str| {
        credential(&Terms {
            issuer: by.clone(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            registry: Some(registry.clone()),
            dt: T0.into(),
            data: json!({ "holder": holder }).as_object().unwrap().clone(),
            ..Terms::default()
        })
        .unwrap()
    };
    let none = |_: &str| None;
    // Key 1 issues credential A at sequence number 2; the issuer then rotates to key 2.
    let a = made("A");
    let iss_a = tel::issue(a.said(), &registry, T0).unwrap();
    issuer.anchor(&iss_a, 1, &mut log).unwrap();
    registries.process(iss_a.clone(), &log).unwrap();
    let sealed_a = log
        .kel(&by)
        .unwrap()
        .event_at(2)
        .unwrap()
        .unwrap()
        .into_owned();
    issuer.rotate(&mut log);
    assert_eq!(
        verify::credential(&a, &log, &registries, &none).status,
        Status::Issued { anchored_at: 2 }
    );
    let before = snapshot(&log, &by);

    // The attacker holds key 1. Step 1: it issues credential B, sealed in an interaction that
    // key 1 signs after the rotation. The interaction is refused, so B is never issued.
    let b = made("B");
    let iss_b = tel::issue(b.said(), &registry, T1).unwrap();
    refused(issuer.anchor(&iss_b, 1, &mut log), "does not verify");
    assert!(registries.process(iss_b, &log).is_err());
    assert!(!verify::credential(&b, &log, &registries, &none).ok);

    // Step 2: it revokes A the same way. Refused; A stays issued.
    let rev_a = tel::revoke(a.said(), &registry, iss_a.said(), T2).unwrap();
    refused(issuer.anchor(&rev_a, 1, &mut log), "does not verify");
    assert!(registries.process(rev_a.clone(), &log).is_err());
    assert_eq!(snapshot(&log, &by), before);
    let report = verify::credential(&a, &log, &registries, &none);
    assert!(report.ok, "{:?}", report.problems);

    // Step 3: it seals the revocation in a second version of the interaction that sealed A's
    // issuance, which key 1 could sign while it was current. That is duplicity: the version
    // first seen stays, no accepted event seals the revocation, and the fork is evidence
    // against every credential of the issuer.
    let other = interact(
        &by,
        2,
        sealed_a.ked["p"].as_str().unwrap(),
        vec![seal(rev_a.pre(), rev_a.sn().unwrap(), rev_a.said())],
    )
    .unwrap();
    assert_eq!(log.process(signed(other, 1)).unwrap(), Outcome::Duplicitous);
    assert!(registries.process(rev_a, &log).is_err());
    let report = verify::credential(&a, &log, &registries, &none);
    assert!(!report.ok && report.issuer_duplicitous);
    assert_eq!(report.status, Status::Issued { anchored_at: 2 });
}

#[test]
fn stale_keys_an_exchange_is_checked_at_the_key_state_it_names() {
    let (mut log, a, b) = two_parties();
    let rot = rotate(&rotation(a.pre(), 1, a.said(), 61)).unwrap();
    let message = |dt: &str| {
        routed::exchange(
            heading(&a, dt, "/chat/say"),
            b.pre(),
            None,
            Sad::new(),
            say("hello"),
            Format::V1,
        )
        .unwrap()
    };
    // Signed by key 60 before the rotation, naming the inception.
    let old = sign_as(message(T0), 60, &a, 0, a.said());
    log.process(signed(rot.clone(), 61)).unwrap();

    // After the rotation the old message still verifies at the key state it names.
    let Checked::By(authors) = routed::authenticate(&old, &log).unwrap() else {
        panic!("the old message verifies");
    };
    assert_eq!(authors[0].at, Some((0, a.said().to_string())));
    // Key 60 cannot sign as of the rotation, nor name the inception as the establishment event
    // at sequence number 1.
    assert!(routed::authenticate(&sign_as(message(T1), 60, &rot, 1, rot.said()), &log).is_err());
    assert!(routed::authenticate(&sign_as(message(T1), 60, &a, 1, a.said()), &log).is_err());
    // Key 61 signs as of the rotation.
    assert!(matches!(
        routed::authenticate(&sign_as(message(T1), 61, &rot, 1, rot.said()), &log).unwrap(),
        Checked::By(_)
    ));
}

// ---- 4.4 thresholds ----

/// An inception over keys `keys`, each at its place, under `kt`, committing to `next` under `nt`.
fn weighted(keys: &[u8], kt: Value, next: &[u8], nt: Value) -> Event {
    incept(&Inception {
        keys: keys.iter().map(|n| signer(*n).public_key()).collect(),
        threshold: Threshold::from_json(&kt).unwrap(),
        next: next.iter().map(|n| commit(*n)).collect(),
        next_threshold: Threshold::from_json(&nt).unwrap(),
        ..Inception::single("", "")
    })
    .unwrap()
}

/// For each set of places, whether a fresh log takes the inception signed by the keys there.
fn accepted_with(icp: &Event, keys: &[u8], sets: &[&[u32]]) -> Vec<bool> {
    sets.iter()
        .map(|places| {
            let by: Vec<(u8, u32)> = places.iter().map(|p| (keys[*p as usize], *p)).collect();
            let mut log = Log::new();
            let taken = log.process(signed_at(icp, &by));
            if let Err(e) = &taken {
                assert!(e.0.contains("signing threshold"), "{e}");
                assert!(log.kel(icp.pre()).is_none());
            }
            taken.is_ok()
        })
        .collect()
}

#[test]
fn thresholds_are_met_at_exactly_their_weight_and_not_just_under() {
    let keys = [1, 2, 3];
    // Weights that sum to one exactly: all three, and no two.
    let thirds = weighted(&keys, json!(["1/3", "1/3", "1/3"]), &[4], json!("1"));
    assert_eq!(
        accepted_with(&thirds, &keys, &[&[0, 1], &[1, 2], &[0, 2], &[0, 1, 2]]),
        [false, false, false, true]
    );
    let mixed = weighted(&keys, json!(["1/6", "1/3", "1/2"]), &[4], json!("1"));
    assert_eq!(
        accepted_with(&mixed, &keys, &[&[1, 2], &[0, 2], &[0, 1], &[0, 1, 2]]),
        [false, false, false, true]
    );
    // Just under one, by a billionth, and exactly one.
    let close = weighted(
        &keys,
        json!(["499999999/1000000000", "1/2", "1/2"]),
        &[4],
        json!("1"),
    );
    assert_eq!(
        accepted_with(&close, &keys, &[&[0, 1], &[0, 2], &[1, 2]]),
        [false, false, true]
    );
    // Two clauses: each must be met.
    let four = [1, 2, 3, 5];
    let clauses = weighted(
        &four,
        json!([["1/2", "1/2"], ["1/2", "1/2"]]),
        &[4],
        json!("1"),
    );
    assert_eq!(
        accepted_with(
            &clauses,
            &four,
            &[&[0, 1], &[2, 3], &[0, 1, 2], &[0, 2], &[0, 1, 2, 3]]
        ),
        [false, false, false, false, true]
    );
    // A weight over a group: the group's two keys together earn its half; one alone earns
    // nothing.
    let nested = weighted(
        &keys,
        json!([{"1/2": ["1/2", "1/2"]}, "1/2"]),
        &[4],
        json!("1"),
    );
    assert_eq!(
        accepted_with(&nested, &keys, &[&[0, 2], &[1, 2], &[0, 1], &[0, 1, 2]]),
        [false, false, false, true]
    );
    // A simple threshold of two, at the edge.
    let two = weighted(&keys, json!("2"), &[4], json!("1"));
    assert_eq!(
        accepted_with(&two, &keys, &[&[0], &[2], &[0, 2]]),
        [false, false, true]
    );
}

/// The text of a message whose controller signatures are `signatures`, each written as given.
fn written(event: &Event, signatures: &[String]) -> String {
    format!(
        "{}-AA{}{}",
        event.text(),
        ['A', 'B', 'C', 'D', 'E'][signatures.len()],
        signatures.concat()
    )
}

#[test]
fn thresholds_count_one_signature_once_however_it_is_written() {
    // Two keys under a threshold of two.
    let icp = weighted(&[1, 2], json!("2"), &[3, 4], json!("2"));
    let raw = signer(1).sign(&icp.raw);
    let one = |code: &str, ondex: Option<u32>| {
        Indexed {
            code: code.into(),
            index: 0,
            ondex,
            raw: raw.clone(),
        }
        .text()
        .unwrap()
    };
    // Key 1's signature written four ways: in both lists, in the current list only, and the
    // big code of each.
    let ways = [
        one("A", Some(0)),
        one("B", None),
        one("2A", Some(0)),
        one("2B", None),
    ];
    let mut log = Log::new();
    for pair in [[0, 0], [0, 1], [0, 2], [1, 3], [2, 3]] {
        let text = written(&icp, &[ways[pair[0]].clone(), ways[pair[1]].clone()]);
        refused(log.process_stream(&text), "signing threshold");
    }
    refused(
        log.process_stream(&written(&icp, &ways)),
        "signing threshold",
    );
    // Key 1's signature at key 2's place does not verify.
    let mut moved = signed_at(&icp, &[(1, 0)]);
    moved
        .signatures
        .push(IndexedSignature::both(1, raw.clone()));
    refused(log.process(moved), "does not verify");
    assert!(log.kel(icp.pre()).is_none());
    // With key 2's signature, it is taken.
    assert_eq!(
        log.process(signed_at(&icp, &[(1, 0), (2, 1)])).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn thresholds_a_rotation_meets_the_prior_next_threshold_by_the_places_it_reveals() {
    // The inception commits to keys 4, 5 and 6, any two of which may rotate.
    let icp = weighted(&[1], json!("1"), &[4, 5, 6], json!(["1/2", "1/2", "1/2"]));
    let pre = icp.pre().to_string();
    let mut log = Log::new();
    log.process(signed(icp.clone(), 1)).unwrap();
    let before = snapshot(&log, &pre);
    // The rotation lists keys 5 and 4, in that order, with weights of a half each.
    let rot = rotate(&Rotation {
        keys: vec![signer(5).public_key(), signer(4).public_key()],
        threshold: Threshold::from_json(&json!(["1/2", "1/2"])).unwrap(),
        ..rotation(&pre, 1, icp.said(), 7)
    })
    .unwrap();
    let by = |n: u8, index: u32, ondex: Option<u32>| IndexedSignature {
        ondex,
        ..IndexedSignature::both(index, signer(n).sign(&rot.raw))
    };
    let attempt = |log: &mut Log, signatures: Vec<IndexedSignature>| {
        log.process(Message::new(rot.clone(), signatures))
    };

    // Step 1: one key revealed, under both thresholds.
    refused(attempt(&mut log, vec![by(5, 0, Some(1))]), "threshold");
    // Step 2: both sign, key 4 in the current list only. The current threshold is met and the
    // prior next threshold is not.
    refused(
        attempt(&mut log, vec![by(5, 0, Some(1)), by(4, 1, None)]),
        "next threshold",
    );
    // Step 3: key 5 twice, at its place in both lists and in the current list only. One place.
    refused(
        attempt(&mut log, vec![by(5, 0, Some(1)), by(5, 0, None)]),
        "threshold",
    );
    // Step 4: wrong places in the prior list. Key 5 claims key 4's commitment, key 4 a place
    // past the list, or key 5 the place of its own index.
    refused(
        attempt(&mut log, vec![by(5, 0, Some(0)), by(4, 1, Some(1))]),
        "committed to at place 0",
    );
    refused(
        attempt(&mut log, vec![by(5, 0, Some(1)), by(4, 1, Some(3))]),
        "committed to at place 3",
    );
    refused(
        attempt(&mut log, vec![by(5, 0, Some(0))]),
        "committed to at place 0",
    );
    // Step 5: wrong places in the current list. Key 4's signature at key 5's place.
    refused(
        attempt(&mut log, vec![by(4, 0, Some(0)), by(5, 1, Some(1))]),
        "does not verify",
    );
    assert_eq!(snapshot(&log, &pre), before);
    // Each key at its places: taken.
    assert_eq!(
        attempt(&mut log, vec![by(5, 0, Some(1)), by(4, 1, Some(0))]).unwrap(),
        Outcome::Accepted
    );
}

// ---- 4.7 witnesses ----

#[test]
fn witnesses_too_few_strangers_duplicates_and_a_changed_pool() {
    // Witnesses 0, 1 and 2, any two of which make an event valid.
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();
    let mut log = Log::new();
    let stranger = witness_key(9);

    // Step 1: one receipt, below the tally.
    refused(
        log.process(witnessed(signed(icp.clone(), 1), &[(0, 0)])),
        "needs 2 witness receipts and has 1",
    );
    // Step 2: witness 0 three times, indexed twice and as a couple. It counts once.
    let thrice = with_couple(
        witnessed(signed(icp.clone(), 1), &[(0, 0), (0, 0)]),
        &witness_key(0),
    );
    refused(log.process(thrice), "has 1");
    // Step 3: a key that is not a witness, as a couple. It does not count.
    let stranger_too = with_couple(witnessed(signed(icp.clone(), 1), &[(0, 0)]), &stranger);
    refused(log.process(stranger_too), "has 1");
    // Step 4: the stranger at a witness's place, and past the list.
    let mut at_one = witnessed(signed(icp.clone(), 1), &[(0, 0)]);
    at_one
        .witness_signatures
        .push(stranger.sign_indexed(&icp.raw, 1));
    refused(log.process(at_one), "receipt of witness 1 does not verify");
    let mut past = witnessed(signed(icp.clone(), 1), &[(0, 0)]);
    past.witness_signatures
        .push(stranger.sign_indexed(&icp.raw, 3));
    refused(log.process(past), "names witness 3");
    assert!(log.kel(&pre).is_none());
    // Two witnesses: taken.
    assert_eq!(
        log.process(witnessed(signed(icp.clone(), 1), &[(0, 0), (2, 2)]))
            .unwrap(),
        Outcome::Accepted
    );

    // Step 5: a rotation removes witness 2 and adds witness 3. The list is now 0, 1, 3, and
    // the receipts that count are those of the list after the rotation.
    let rot = rotate(&Rotation {
        witness_threshold: 2,
        cuts: vec![wit(2)],
        adds: vec![wit(3)],
        ..rotation(&pre, 1, icp.said(), 2)
    })
    .unwrap();
    let before = snapshot(&log, &pre);
    let removed = with_couple(
        witnessed(signed(rot.clone(), 2), &[(0, 0)]),
        &witness_key(2),
    );
    refused(log.process(removed), "has 1");
    refused(
        log.process(witnessed(signed(rot.clone(), 2), &[(0, 0), (2, 2)])),
        "receipt of witness 2 does not verify",
    );
    assert_eq!(snapshot(&log, &pre), before);
    assert_eq!(
        log.process(witnessed(signed(rot.clone(), 2), &[(0, 0), (3, 2)]))
            .unwrap(),
        Outcome::Accepted
    );
    // Witness 2's receipt of a later event does not count either.
    let ixn = interact(&pre, 2, rot.said(), vec![]).unwrap();
    let before = snapshot(&log, &pre);
    let removed = with_couple(
        witnessed(signed(ixn.clone(), 2), &[(1, 1)]),
        &witness_key(2),
    );
    refused(log.process(removed), "has 1");
    assert_eq!(snapshot(&log, &pre), before);
    log.process(witnessed(signed(ixn.clone(), 2), &[(1, 1), (3, 2)]))
        .unwrap();

    // Step 6: a rotation that replaces the whole pool with witnesses 4 and 5.
    let wholesale = |tally: u64| {
        rotate(&Rotation {
            witness_threshold: tally,
            cuts: vec![wit(0), wit(1), wit(3)],
            adds: vec![wit(4), wit(5)],
            ..rotation(&pre, 3, ixn.said(), 3)
        })
        .unwrap()
    };
    let before = snapshot(&log, &pre);
    // A tally above the new pool, or of none over a pool, does not fit.
    refused(
        log.process(witnessed(signed(wholesale(3), 3), &[(4, 0), (5, 1)])),
        "does not fit",
    );
    refused(log.process(signed(wholesale(0), 3)), "does not fit");
    // The old pool's receipts, as couples, do not count; nor is one of the two new witnesses
    // enough where the tally is both.
    let swap = wholesale(2);
    let old_pool = [0, 1, 3].iter().fold(signed(swap.clone(), 3), |m, n| {
        with_couple(m, &witness_key(*n))
    });
    refused(log.process(old_pool), "has 0");
    refused(
        log.process(witnessed(signed(swap.clone(), 3), &[(4, 0)])),
        "has 1",
    );
    // The old pool at the new places does not verify.
    refused(
        log.process(witnessed(signed(swap.clone(), 3), &[(0, 0), (1, 1)])),
        "does not verify",
    );
    assert_eq!(snapshot(&log, &pre), before);
    assert_eq!(
        log.process(witnessed(signed(swap.clone(), 3), &[(4, 0), (5, 1)]))
            .unwrap(),
        Outcome::Accepted
    );
    let state = log.kel(&pre).unwrap().state().cloned().unwrap();
    assert_eq!(state.witnesses, [wit(4), wit(5)]);
    assert_eq!(state.witness_threshold, 2);

    // Step 7: the whole pool removed. A tally of one fits no pool; with a tally of none, a
    // later event needs no receipt, and an indexed receipt names a witness there is none of.
    let alone = |tally: u64| {
        rotate(&Rotation {
            witness_threshold: tally,
            cuts: vec![wit(4), wit(5)],
            ..rotation(&pre, 4, swap.said(), 4)
        })
        .unwrap()
    };
    refused(
        log.process(witnessed(signed(alone(1), 4), &[(4, 0)])),
        "does not fit",
    );
    refused(
        log.process(witnessed(signed(alone(0), 4), &[(4, 0), (5, 1)])),
        "names witness 0",
    );
    assert_eq!(log.process(signed(alone(0), 4)).unwrap(), Outcome::Accepted);
    assert!(log.kel(&pre).unwrap().state().unwrap().witnesses.is_empty());
    let after = interact(&pre, 5, alone(0).said(), vec![]).unwrap();
    refused(
        log.process(witnessed(signed(after.clone(), 4), &[(4, 0)])),
        "names witness 0",
    );
    assert_eq!(log.process(signed(after, 4)).unwrap(), Outcome::Accepted);
}

#[test]
fn witnesses_receipts_that_come_later_count_only_from_the_pool_in_force() {
    // An event held in escrow for its receipts takes them as they come. A stranger's receipt
    // and a duplicate leave it waiting, one that does not verify is refused, and the last one
    // it needs takes it in.
    let icp = incept(&terms(1, &[0, 1], 2)).unwrap();
    let pre = icp.pre().to_string();
    let mut log = Log::new();
    assert_eq!(
        log.receive(witnessed(signed(icp.clone(), 1), &[(0, 0)]), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    let receipt_by = |n: u8, place: Option<u32>| {
        let mut message = Message::new(receipt(&pre, 0, icp.said()).unwrap(), vec![]);
        match place {
            Some(i) => message
                .witness_signatures
                .push(witness_key(n).sign_indexed(&icp.raw, i)),
            None => message
                .receipts
                .push((wit(n), witness_key(n).sign(&icp.raw))),
        }
        message
    };
    for (n, place) in [(9, None), (0, Some(0)), (0, None)] {
        assert_eq!(
            log.receive(receipt_by(n, place), Source::Remote).unwrap(),
            Outcome::Escrowed(Escrow::PartlyWitnessed),
            "witness {n}"
        );
    }
    refused(
        log.receive(receipt_by(9, Some(1)), Source::Remote),
        "does not verify",
    );
    assert!(log.kel(&pre).is_none());
    assert_eq!(
        log.receive(receipt_by(1, Some(1)), Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(witness::tally(&log, &pre, 0).unwrap().unwrap().receipts, 2);
}
