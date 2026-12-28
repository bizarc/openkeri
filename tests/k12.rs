//! Roadmap row K12: storage behind a trait. The store itself, a log written
//! through to a store change by change and opened again, a store that was
//! altered, and the state holders that keep one record. The rows' own tests
//! (`k5.rs` to `k9.rs`, `merkle.rs`) store and open again every state they
//! build: logs with recovery, delegation, escrows and endorsements, both
//! kinds of registry, reply records, endpoints and exchanges.

use openkeri::event::{incept, interact, rotate, Event, Inception, Message, Rotation};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::store::{self, Change, Memory, Persist, Saved, Scoped, Store, Stored};
use openkeri::threshold::Threshold;
use openkeri::witness::Witness;
use serde_json::json;

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn inception(base: u8) -> Event {
    incept(&Inception::single(
        &signer(base).public_key(),
        &key_digest(&signer(base + 1).public_key()),
    ))
    .unwrap()
}

/// A rotation of `icp`'s identifier at `sn` to the key committed, committing to the one after.
fn rotation(pre: &str, base: u8, sn: u128, prior: &str) -> Event {
    rotate(&Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![signer(base + 1).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(base + 2).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap()
}

/// A store that counts the batches and the writes it is given.
#[derive(Default)]
struct Counting {
    held: Memory,
    batches: Vec<usize>,
}

impl Store for Counting {
    fn get(&self, table: &str, key: &[u8]) -> openkeri::Result<Option<Vec<u8>>> {
        self.held.get(table, key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> openkeri::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.held.range(table, prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> openkeri::Result<()> {
        self.batches.push(changes.len());
        self.held.apply(changes)
    }
}

#[test]
fn a_store_is_tables_of_ordered_keys() {
    let mut store = Memory::new();
    assert!(store.is_empty());
    assert_eq!(store.get("t", b"a").unwrap(), None);
    assert!(store.range("t", b"").unwrap().is_empty());
    store
        .apply(&[
            Change::put("t", b"b/2".to_vec(), b"two".to_vec()),
            Change::put("t", b"a".to_vec(), b"one".to_vec()),
            Change::put("t", b"b/1".to_vec(), b"first".to_vec()),
            Change::put("u", b"a".to_vec(), b"other".to_vec()),
            Change::put("t", b"c".to_vec(), b"gone".to_vec()),
            Change::delete("t", b"c".to_vec()),
            Change::delete("never", b"c".to_vec()),
        ])
        .unwrap();
    assert_eq!(store.get("t", b"a").unwrap().as_deref(), Some(&b"one"[..]));
    assert_eq!(store.get("t", b"c").unwrap(), None);
    // A range is the keys under a prefix, in key order; a put over a key replaces its value.
    let keys = |store: &Memory, prefix: &[u8]| -> Vec<Vec<u8>> {
        store
            .range("t", prefix)
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    assert_eq!(keys(&store, b""), [&b"a"[..], b"b/1", b"b/2"]);
    assert_eq!(keys(&store, b"b/"), [&b"b/1"[..], b"b/2"]);
    assert!(keys(&store, b"z").is_empty());
    store
        .apply(&[Change::put("t", b"a".to_vec(), b"uno".to_vec())])
        .unwrap();
    assert_eq!(store.get("t", b"a").unwrap().as_deref(), Some(&b"uno"[..]));
    assert_eq!(store.len(), 4);
    assert_eq!(store.tables().collect::<Vec<_>>(), ["t", "u"]);

    // A scope keeps one holder's tables apart from another's in the same store.
    let mut scoped = Scoped::new(store, "witness");
    assert_eq!(scoped.get("t", b"a").unwrap(), None);
    scoped
        .apply(&[Change::put("t", b"a".to_vec(), b"mine".to_vec())])
        .unwrap();
    assert_eq!(scoped.range("t", b"").unwrap().len(), 1);
    scoped.apply(&[Change::delete("t", b"a".to_vec())]).unwrap();
    assert!(scoped.range("t", b"").unwrap().is_empty());
    let store = scoped.into_store();
    assert_eq!(store.get("t", b"a").unwrap().as_deref(), Some(&b"uno"[..]));

    // Keys of parts sort by their parts, and a number sorts in number order.
    let key = store::key(&["EAbc", &store::number(10)]);
    assert!(store::key(&["EAbc", &store::number(9)]) < key);
    assert_eq!(store::parts(&key).unwrap(), ["EAbc", &store::number(10)]);
    assert_eq!(
        store::number_of(&store::number(u128::MAX)).unwrap(),
        u128::MAX
    );
    assert!(store::number_of("x").is_err());
    // A value is a line of fields and a body of any bytes.
    let value = store::pack(&json!({ "order": 3 }), b"\x00\n\xff");
    let (fields, body) = store::unpack(&value).unwrap();
    assert_eq!(
        (fields["order"].as_u64(), body),
        (Some(3), &b"\x00\n\xff"[..])
    );
    assert!(store::unpack(b"no line").is_err());

    // What was saved of a table is compared with what is given: only the difference is written.
    let mut saved = Saved::default();
    let one = (b"a".to_vec(), b"1".to_vec());
    let two = (b"b".to_vec(), b"2".to_vec());
    assert_eq!(saved.diff("t", vec![one.clone(), two.clone()]).len(), 2);
    assert!(saved.diff("t", vec![one.clone(), two.clone()]).is_empty());
    assert_eq!(
        saved.diff("t", vec![(b"a".to_vec(), b"changed".to_vec())]),
        [
            Change::put("t", b"a".to_vec(), b"changed".to_vec()),
            Change::delete("t", b"b".to_vec()),
        ]
    );
    assert_eq!(saved.diff("other", vec![one]).len(), 1);
}

#[test]
fn a_log_writes_each_change_as_it_happens_and_opens_again() {
    let mut log = Stored::new(Log::new(), Counting::default()).unwrap();
    assert!(log.store().batches.is_empty());
    log.update(|l| l.set_time("2026-12-07T10:00:00.000000+00:00"))
        .unwrap()
        .unwrap();

    // An accepted event is one write, in one batch.
    let icp = inception(1);
    let pre = icp.pre().to_string();
    let taken = log
        .update(|l| l.process(signed(icp.clone(), &signer(1))))
        .unwrap();
    assert_eq!(taken.unwrap(), Outcome::Accepted);
    assert_eq!(log.store().batches, [1]);
    // The state is read through the wrapper as before.
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 0);
    // The same event again changes nothing, so nothing is written.
    let again = log
        .update(|l| l.process(signed(icp.clone(), &signer(1))))
        .unwrap();
    assert_eq!(again.unwrap(), Outcome::Duplicate);
    // A refused event writes nothing.
    assert!(log
        .update(|l| l.process(signed(icp.clone(), &signer(9))))
        .is_ok());
    assert_eq!(log.store().batches, [1]);

    // An event that arrives early waits: the escrow is written. When the one before it comes,
    // both are accepted and the escrow is emptied, in one batch.
    let first = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let second = interact(&pre, 2, first.said(), vec![]).unwrap();
    let early = log
        .update(|l| l.receive(signed(second.clone(), &signer(1)), Source::Remote))
        .unwrap();
    assert_eq!(early.unwrap(), Outcome::Escrowed(Escrow::OutOfOrder));
    assert_eq!(log.store().batches, [1, 1]);
    assert_eq!(log.store().held.range("kel.escrow", b"").unwrap().len(), 1);
    log.update(|l| l.receive(signed(first.clone(), &signer(1)), Source::Remote))
        .unwrap()
        .unwrap();
    assert_eq!(log.store().batches, [1, 1, 3]);
    assert!(log
        .store()
        .held
        .range("kel.escrow", b"")
        .unwrap()
        .is_empty());

    // A rotation over the two interactions supersedes them: three writes, the rotation and the
    // two it replaced. Then one of those comes again from an attacker and is refused.
    let rot = rotation(&pre, 1, 1, icp.said());
    let recovered = log
        .update(|l| l.process(signed(rot.clone(), &signer(2))))
        .unwrap();
    assert_eq!(recovered.unwrap(), Outcome::Recovered(2));
    assert_eq!(log.store().batches, [1, 1, 3, 3]);
    // A second rotation at the same place, validly signed, is a fork: one write.
    let other = rotate(&Rotation {
        next: vec![key_digest(&signer(40).public_key())],
        ..Rotation {
            pre: pre.clone(),
            sn: 1,
            prior: icp.said().into(),
            keys: vec![signer(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        }
    })
    .unwrap();
    let forked = log
        .update(|l| l.process(signed(other, &signer(2))))
        .unwrap();
    assert_eq!(forked.unwrap(), Outcome::Duplicitous);
    assert_eq!(log.store().batches, [1, 1, 3, 3, 1]);
    // An identifier of the validator's own is a write, once.
    log.update(|l| l.own(&pre)).unwrap();
    log.update(|l| l.own(&pre)).unwrap();
    assert_eq!(log.store().batches.len(), 6);

    // Opened again from the store: the same events at the same first-seen numbers and times,
    // the superseded ones and the fork, and the identifier still the validator's own.
    let (was, counting) = log.into_parts();
    let store = counting.held;
    let mut again = Stored::open(store.clone(), |s| Log::open(s)).unwrap();
    let (kel, old) = (again.kel(&pre).unwrap(), was.kel(&pre).unwrap());
    assert_eq!(
        kel.replay().map(Result::unwrap).collect::<Vec<_>>(),
        old.replay().map(Result::unwrap).collect::<Vec<_>>()
    );
    assert_eq!(
        kel.replay()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .iter()
            .map(|(n, _)| *n)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert_eq!(kel.superseded().unwrap().len(), 2);
    assert_eq!(kel.forks().unwrap(), old.forks().unwrap());
    assert_eq!(kel.state(), old.state());
    assert!(again.owns(&pre));
    // Opening wrote nothing, and the log goes on from where it was: the next event is one write
    // at the next first-seen number.
    assert_eq!(again.store(), &store);
    let next = interact(&pre, 2, rot.said(), vec![]).unwrap();
    again
        .update(|l| l.process_local(signed(next.clone(), &signer(2))))
        .unwrap()
        .unwrap();
    assert_eq!(again.store().len(), store.len() + 1);
    assert_eq!(
        again.kel(&pre).unwrap().first_seen(next.said()).unwrap(),
        Some(4)
    );
    let (_, store) = again.into_parts();
    assert_eq!(
        Log::open(&store)
            .unwrap()
            .kel(&pre)
            .unwrap()
            .state()
            .unwrap()
            .sn,
        2
    );

    // A log built in memory first and put behind a store later writes all of it.
    let mut built = Log::new();
    built.process(signed(icp.clone(), &signer(1))).unwrap();
    built.process(signed(first, &signer(1))).unwrap();
    let late = Stored::new(built, Memory::new()).unwrap();
    assert_eq!(late.store().len(), 2);
    // A log that holds events is not loaded over.
    assert!(late.into_parts().0.load(&store).is_err());
}

#[test]
fn a_store_that_was_altered_does_not_open() {
    let icp = inception(1);
    let pre = icp.pre().to_string();
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    log.process(signed(ixn.clone(), &signer(1))).unwrap();
    let (_, store) = Stored::new(log, Memory::new()).unwrap().into_parts();
    assert!(Log::open(&store).is_ok());
    let records = store.range("kel.event", b"").unwrap();
    assert_eq!(records.len(), 2);
    let refused = |store: &Memory, words: &str| {
        let error = Log::open(store).unwrap_err();
        assert!(error.0.contains(words), "{error}");
    };

    // A signature changed: the event no longer verifies.
    let mut forged = store.clone();
    let (key, mut value) = records[1].clone();
    let last = value.len() - 3;
    value[last] = if value[last] == b'A' { b'B' } else { b'A' };
    forged
        .apply(&[Change::put("kel.event", key, value)])
        .unwrap();
    refused(&forged, "does not hold");

    // An event put in that its keys did not sign.
    let mut planted = store.clone();
    let wrong = signed(interact(&pre, 2, ixn.said(), vec![]).unwrap(), &signer(9));
    let value = store::pack(
        &json!({ "order": 2, "from": "remote", "at": null, "superseded": false }),
        &wrong.encode_bytes().unwrap(),
    );
    let key = store::key(&[&pre, &store::number(2)]);
    planted
        .apply(&[Change::put("kel.event", key, value)])
        .unwrap();
    refused(&planted, "does not hold");

    // An event removed from the middle: the one after it has nothing to follow.
    let mut cut = store.clone();
    cut.apply(&[Change::delete("kel.event", records[0].0.clone())])
        .unwrap();
    refused(&cut, "does not hold");

    // An event moved to another first-seen number.
    let mut moved = store.clone();
    moved
        .apply(&[
            Change::delete("kel.event", records[1].0.clone()),
            Change::put(
                "kel.event",
                store::key(&[&pre, &store::number(7)]),
                records[1].1.clone(),
            ),
        ])
        .unwrap();
    refused(&moved, "do not put it there");

    // A value that is not in its form.
    let mut broken = store.clone();
    broken
        .apply(&[Change::put(
            "kel.event",
            records[0].0.clone(),
            b"junk".to_vec(),
        )])
        .unwrap();
    assert!(Log::open(&broken).is_err());
}

#[test]
fn a_witness_and_a_gathering_keep_their_state_in_a_store() {
    // A witness's records are its log's, under a scope of its own in a shared store.
    let key = Signer::from_seed(&[101; 32], false);
    let icp = incept(&Inception {
        witnesses: vec![key.public_key()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    })
    .unwrap();
    let witness = Witness::new(Signer::from_seed(&[101; 32], false)).unwrap();
    let mut witness = Stored::new(witness, Scoped::new(Memory::new(), "witness")).unwrap();
    witness
        .update(|w| w.witness(signed(icp.clone(), &signer(1)), Source::Local))
        .unwrap()
        .unwrap();
    let held = witness.receipts(icp.pre(), 0).unwrap();
    let (_, scoped) = witness.into_parts();
    let store = scoped.into_store();
    assert!(store.tables().all(|table| table.starts_with("witness/")));

    // The witness is made again with its key, and its log is loaded from the store: the event
    // and the receipt it gave are there.
    let scoped = Scoped::new(store, "witness");
    let mut again = Witness::new(key).unwrap();
    again.log.load(&scoped).unwrap();
    assert_eq!(again.receipts(icp.pre(), 0).unwrap(), held);
    assert!(again.log.owns(again.pre()));

    // A group gathering holds its event and the signatures so far.
    use openkeri::group::Gathering;
    let group = incept(&Inception {
        keys: vec![signer(1).public_key(), signer(11).public_key()],
        threshold: Threshold::Simple(2),
        next: vec![
            key_digest(&signer(2).public_key()),
            key_digest(&signer(12).public_key()),
        ],
        next_threshold: Threshold::Simple(2),
        ..Inception::single(&signer(1).public_key(), "")
    })
    .unwrap();
    let log = Log::new();
    let mut gathering =
        Stored::new(Gathering::new(group.clone(), &log).unwrap(), Memory::new()).unwrap();
    gathering.update(|g| g.sign(&signer(1))).unwrap().unwrap();
    assert!(!gathering.ready());
    let (_, store) = gathering.into_parts();
    assert!(
        Gathering::open(&store, "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &log)
            .unwrap()
            .is_none()
    );
    let mut again = Stored::open(store, |s| {
        Ok(Gathering::open(s, group.said(), &log)?.expect("stored"))
    })
    .unwrap();
    again.update(|g| g.sign(&signer(11))).unwrap().unwrap();
    assert!(again.ready());
    assert_eq!(again.complete().signatures.len(), 2);
    assert_eq!(again.store().len(), 1);
}

#[cfg(all(feature = "argon2", feature = "x25519"))]
#[test]
fn a_keeper_is_one_record_and_every_secret_in_it_is_a_cipher() {
    use openkeri::keep::{self, Keeper, Terms};
    use openkeri::salt::Tier;
    const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";
    assert!(Keeper::open(&Memory::new(), None).unwrap().is_none());
    let (seed, aeid) = keep::passcode("0123456789abcdefghijk", Tier::Test).unwrap();
    let mut keeper =
        Stored::new(Keeper::new(Some(SALT), Tier::Test).unwrap(), Memory::new()).unwrap();
    keeper.update(|k| k.protect(&seed)).unwrap().unwrap();
    assert_eq!(keeper.aeid(), aeid);
    let made = keeper
        .update(|k| k.incept(&Terms::default()))
        .unwrap()
        .unwrap();
    let pre = made.keys[0].clone();
    keeper.update(|k| k.rotate(&pre, 1)).unwrap().unwrap();
    let signature = keeper.sign(&pre, b"a message").unwrap();
    let (was, store) = keeper.into_parts();

    // One record, rewritten at each change; the salt and the seeds are not in it in the clear.
    assert_eq!(store.len(), 1);
    let text = String::from_utf8(store.get("keep.keeper", b"keeper").unwrap().unwrap()).unwrap();
    assert!(!text.contains(SALT) && !text.contains(seed.as_str()));
    // Opened with the seed, it signs as before; without the seed it does not open.
    let again = Keeper::open(&store, Some(&seed)).unwrap().unwrap();
    assert_eq!(again.export(), was.export());
    assert_eq!(again.sign(&pre, b"a message").unwrap(), signature);
    assert!(Keeper::open(&store, None).is_err());
}

// A state holder's changes can be taken without a store, for a holder that keeps none.
#[test]
fn changes_are_given_once() {
    let mut log = Log::new();
    log.process(signed(inception(1), &signer(1))).unwrap();
    let mut saved = Saved::default();
    assert_eq!(log.changes(&mut saved).unwrap().len(), 1);
    assert!(log.changes(&mut saved).unwrap().is_empty());
}

/// An identifier the validator gives up: its events are taken from any source again, on every
/// other check, and a log opened from the store has given it up too.
#[test]
fn an_identifier_given_up_takes_remote_events_again() {
    let icp = inception(1);
    let pre = icp.pre().to_string();
    let mut log = Stored::new(Log::new(), Memory::new()).unwrap();
    log.update(|l| l.own(&pre)).unwrap();
    log.update(|l| l.process_local(signed(icp.clone(), &signer(1))))
        .unwrap()
        .unwrap();

    // While it is the validator's own, a remote rotation waits.
    let rot = rotation(&pre, 1, 1, icp.said());
    let outcome = log
        .update(|l| l.receive(signed(rot.clone(), &signer(2)), Source::Remote))
        .unwrap();
    assert_eq!(outcome.unwrap(), Outcome::Escrowed(Escrow::Misfit));
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 0);

    // Given up, what waited is taken, and what comes next.
    log.update(|l| l.disown(&pre)).unwrap().unwrap();
    assert!(!log.owns(&pre));
    assert!(log.escrowed().is_empty());
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 1);
    let next = rotation(&pre, 2, 2, rot.said());
    // An event its keys did not sign is refused as before.
    assert!(log
        .update(|l| l.receive(signed(next.clone(), &signer(9)), Source::Remote))
        .unwrap()
        .is_err());
    log.update(|l| l.receive(signed(next.clone(), &signer(3)), Source::Remote))
        .unwrap()
        .unwrap();
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 2);

    // The store opens the same: given up, at the same event.
    let (_, store) = log.into_parts();
    let mut again = Stored::open(store, |s| Log::open(s)).unwrap();
    assert!(!again.owns(&pre));
    assert_eq!(again.kel(&pre).unwrap().state().unwrap().said, next.said());

    // Taken on again, it counts from there.
    again.update(|l| l.own(&pre)).unwrap();
    let after = interact(&pre, 3, next.said(), vec![]).unwrap();
    let outcome = again
        .update(|l| l.receive(signed(after, &signer(3)), Source::Remote))
        .unwrap();
    assert_eq!(outcome.unwrap(), Outcome::Escrowed(Escrow::Misfit));
    let (_, store) = again.into_parts();
    let reopened = Log::open(&store).unwrap();
    assert!(reopened.owns(&pre));
    assert_eq!(reopened.escrowed().len(), 1);

    // A witness's own identifier is not given up; one never the validator's own changes nothing.
    let witness = Signer::from_seed(&[7; 32], false).public_key();
    let mut log = Log::new();
    log.own(&witness);
    assert!(log.disown(&witness).is_err());
    assert!(log.owns(&witness));
    log.disown(&pre).unwrap();
}
