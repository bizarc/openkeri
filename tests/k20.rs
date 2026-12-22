//! Roadmap row K20: state larger than memory, and secrets wiped. A log, the credential
//! registries of both kinds and a mailbox read through their store: at most a limit of them
//! in memory, and the rest read back, and verified again, when they are asked for. Secrets
//! are wiped from memory when they are dropped.

use openkeri::event::{incept, interact, seal, Event, Format, Inception, Message};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::observer::Observer;
use openkeri::registry;
use openkeri::said::Kind;
use openkeri::store::{self, Change, Memory, Shared, Store, Stored};
use openkeri::tel::{self, Status};
use serde_json::Value;

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// An identifier with one key and no witnesses, which interacts to anchor seals.
struct Party {
    key: Signer,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    fn new(n: u8) -> (Self, Message) {
        let key = signer(n);
        let icp = incept(&Inception::single(
            &key.public_key(),
            &key_digest(&signer(n.wrapping_add(100)).public_key()),
        ))
        .unwrap();
        let party = Self {
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            key,
        };
        let message = signed(icp, &party.key);
        (party, message)
    }

    /// The next interaction, anchoring `seals`.
    fn interact(&mut self, seals: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        signed(ixn, &self.key)
    }
}

/// Every identifier's key state, by identifier.
fn states(log: &Log) -> Vec<(String, u128, String)> {
    let mut states: Vec<(String, u128, String)> = log
        .identifiers()
        .map(|pre| {
            let state = log.kel(pre).unwrap().state().unwrap().clone();
            (pre.clone(), state.sn, state.said)
        })
        .collect();
    states.sort();
    states
}

/// A store holding the logs of `count` identifiers, each with one interaction past its
/// inception, and the identifiers.
fn many_logs(count: u8) -> (Shared<Memory>, Vec<Party>) {
    let shared = Shared::new(Memory::new());
    let mut stored = Stored::new(Log::new(), shared.clone()).unwrap();
    let mut parties = Vec::new();
    for n in 1..=count {
        let (mut party, icp) = Party::new(n);
        let ixn = party.interact(vec![]);
        for message in [icp, ixn] {
            let outcome = stored.update(|log| log.process(message)).unwrap();
            assert_eq!(outcome.unwrap(), Outcome::Accepted);
        }
        parties.push(party);
    }
    (shared, parties)
}

#[test]
fn a_log_past_its_limit_reads_each_identifier_back_from_its_store() {
    let (shared, mut parties) = many_logs(12);
    let whole = Log::open(&shared).unwrap();
    assert_eq!(whole.in_memory(), 12);

    // Opened through its store with room for 4, the log holds every identifier and keeps 4 in
    // memory. Each of the others is read back, and verified again, when it is asked for.
    let through = Log::open_through(&shared, 4).unwrap();
    assert_eq!(through.identifiers().count(), 12);
    assert_eq!(through.in_memory(), 4);
    assert_eq!(states(&through), states(&whole));
    assert_eq!(through.in_memory(), 4);

    // An event of an identifier not in memory brings its log in, and what changes is written.
    let mut stored = Stored::open(shared.clone(), |store| Log::open_through(store, 4)).unwrap();
    for party in parties.iter_mut() {
        let ixn = party.interact(vec![]);
        let outcome = stored.update(|log| log.process(ixn)).unwrap();
        assert_eq!(outcome.unwrap(), Outcome::Accepted);
        assert!(stored.held_mut().in_memory() <= 5);
    }
    let (held, _) = stored.into_parts();
    let again = Log::open(&shared).unwrap();
    assert_eq!(states(&held), states(&again));
    assert!(states(&again).iter().all(|(_, sn, _)| *sn == 2));

    // A new identifier is taken in, and the limit still holds.
    let mut stored = Stored::open(shared.clone(), |store| Log::open_through(store, 4)).unwrap();
    let (_, icp) = Party::new(200);
    let outcome = stored.update(|log| log.process(icp)).unwrap();
    assert_eq!(outcome.unwrap(), Outcome::Accepted);
    assert_eq!(stored.held_mut().identifiers().count(), 13);
    assert_eq!(Log::open(&shared).unwrap().identifiers().count(), 13);
}

/// The key of the last stored event of `pre`.
fn last_event(shared: &Shared<Memory>, pre: &str) -> Vec<u8> {
    let events = shared.range("kel.event", &[]).unwrap();
    let mut keys = events.into_iter().map(|(key, _)| key);
    keys.rfind(|key| store::parts(key).unwrap()[0] == pre)
        .unwrap()
}

/// The key of the first stored event of `pre` and the stored record of another event.
fn swap(shared: &Shared<Memory>, pre: &str, other: &str) -> Change {
    let events = shared.range("kel.event", &[]).unwrap();
    let key = events
        .iter()
        .find(|(key, _)| store::parts(key).unwrap()[0] == pre)
        .map(|(key, _)| key.clone())
        .unwrap();
    let value = events
        .iter()
        .find(|(key, _)| store::parts(key).unwrap()[0] == other)
        .map(|(_, value)| value.clone())
        .unwrap();
    Change::put("kel.event", key, value)
}

#[test]
fn a_store_altered_after_the_log_opened_is_found_when_a_log_is_read_back() {
    let (mut shared, mut parties) = many_logs(3);
    let log = Log::open_through(&shared, 1).unwrap();
    // The events are read in the order they were taken in, and the last log read stays in
    // memory: the first two are in the store alone.
    assert_eq!((log.identifiers().count(), log.in_memory()), (3, 1));
    let (first, second) = (parties[0].pre.clone(), parties[1].pre.clone());

    // The store is changed under the log: the first identifier's inception is replaced by the
    // second's.
    shared.apply(&[swap(&shared, &first, &second)]).unwrap();

    // What reads the altered event is an error, and never a log without it.
    let mut log = log;
    let kel = log.read(&first).unwrap().unwrap();
    assert!(kel.message_at(0).is_err());
    assert!(kel.messages().any(|m| m.is_err()));
    assert!(kel.replay_messages(0).any(|m| m.is_err()));
    let kel = log.read(&second).unwrap().unwrap();
    assert!(kel.messages().all(|m| m.is_ok()));

    // Where the latest event is the altered one, the log is not given, and an event of it is
    // refused rather than starting the log again.
    let latest = last_event(&shared, &first);
    shared
        .apply(&[Change::put("kel.event", latest, b"{}".to_vec())])
        .unwrap();
    let ixn = parties[0].interact(vec![]);
    assert!(log.process(ixn).is_err());
    assert!(log.read(&first).is_err());
    assert!(log.kel(&first).is_none());

    // Opened again, whole or through the store, the altered store is refused.
    assert!(Log::open(&shared).is_err());
    assert!(Log::open_through(&shared, 1).is_err());
}

/// An observer with `count` registries of each kind, each with one credential issued, written
/// to a store; and the issuer, the registries and the credentials.
struct Registries {
    shared: Shared<Memory>,
    issuer: Party,
    tel: Vec<(String, String, String)>,
    states: Vec<(String, String, String)>,
}

fn many_registries(count: u8) -> Registries {
    let shared = Shared::new(Memory::new());
    let mut stored = Stored::new(Observer::new(), shared.clone()).unwrap();
    let (mut issuer, icp) = Party::new(1);
    stored.update(|o| o.log.process(icp)).unwrap().unwrap();
    let take = |stored: &mut Stored<Observer, Shared<Memory>>, issuer: &mut Party, seals| {
        let ixn = issuer.interact(seals);
        stored.update(|o| o.log.process(ixn)).unwrap().unwrap();
    };
    let (mut tel, mut states) = (Vec::new(), Vec::new());
    let format = Format::v2(Kind::Json);
    for n in 0..count {
        let vcp = tel::registry_incept(&issuer.pre, &format!("{NONCE}{n}")).unwrap();
        take(
            &mut stored,
            &mut issuer,
            vec![seal(vcp.pre(), 0, vcp.said())],
        );
        stored
            .update(|o| o.tel.process(vcp.clone(), &o.log))
            .unwrap()
            .unwrap();
        let credential = format!("ECredential{n:033}");
        let iss = tel::issue(&credential, vcp.pre(), DT).unwrap();
        take(
            &mut stored,
            &mut issuer,
            vec![seal(iss.pre(), 0, iss.said())],
        );
        stored
            .update(|o| o.tel.process(iss.clone(), &o.log))
            .unwrap()
            .unwrap();
        tel.push((
            vcp.pre().to_string(),
            credential.clone(),
            iss.said().to_string(),
        ));

        let rip = registry::incept(
            &issuer.pre,
            &format!("0ABhY2Rjc3BlY3dvcmtyYXc{n}"),
            DT,
            format,
        )
        .unwrap();
        take(&mut stored, &mut issuer, vec![rip.anchor().unwrap()]);
        stored
            .update(|o| o.registries.process(rip.clone(), &o.log))
            .unwrap()
            .unwrap();
        let rd = rip.said().to_string();
        let upd = registry::update(&rd, 1, rip.said(), DT, &credential, "issued", format).unwrap();
        take(&mut stored, &mut issuer, vec![upd.anchor().unwrap()]);
        stored
            .update(|o| o.registries.process(upd.clone(), &o.log))
            .unwrap()
            .unwrap();
        states.push((rd, upd.said().to_string(), credential));
    }
    Registries {
        shared,
        issuer,
        tel,
        states,
    }
}

fn stated(observer: &Observer, rd: &str, td: &str) -> Option<String> {
    match observer.registries.state(rd, td).unwrap() {
        registry::State::Stated(standing) => Some(standing.state),
        _ => None,
    }
}

#[test]
fn registries_past_their_limit_are_read_back_and_taken_in_again() {
    let mut held = many_registries(5);
    let whole = Observer::open(&held.shared).unwrap();
    assert_eq!(whole.tel.in_memory(), 5);
    assert_eq!(whole.registries.in_memory(), 5);

    let through = Observer::open_through(&held.shared, 2).unwrap();
    assert_eq!(through.tel.identifiers().count(), 5);
    assert_eq!(through.registries.identifiers().count(), 5);
    assert_eq!(through.tel.in_memory(), 2);
    assert_eq!(through.registries.in_memory(), 2);
    for (registry, credential, _) in &held.tel {
        assert!(matches!(
            through.tel.status(registry, credential).unwrap(),
            Status::Issued { .. }
        ));
    }
    for (rd, _, credential) in &held.states {
        assert_eq!(stated(&through, rd, credential).as_deref(), Some("issued"));
    }

    // A revocation in a registry not in memory brings it in, and is written.
    let mut stored = Stored::open(held.shared.clone(), |store| {
        Observer::open_through(store, 2)
    })
    .unwrap();
    let (registry, credential, issued) = held.tel[0].clone();
    let rev = tel::revoke(&credential, &registry, &issued, DT).unwrap();
    let ixn = held.issuer.interact(vec![seal(rev.pre(), 1, rev.said())]);
    stored.update(|o| o.log.process(ixn)).unwrap().unwrap();
    stored
        .update(|o| o.tel.process(rev, &o.log))
        .unwrap()
        .unwrap();

    let (rd, prior, credential) = held.states[0].clone();
    let format = Format::v2(Kind::Json);
    let upd = registry::update(&rd, 2, &prior, DT, &credential, "revoked", format).unwrap();
    let ixn = held.issuer.interact(vec![upd.anchor().unwrap()]);
    stored.update(|o| o.log.process(ixn)).unwrap().unwrap();
    stored
        .update(|o| o.registries.process(upd, &o.log))
        .unwrap()
        .unwrap();
    assert!(stored.held_mut().tel.in_memory() <= 3);
    assert!(stored.held_mut().registries.in_memory() <= 3);

    let again = Observer::open(&held.shared).unwrap();
    assert!(matches!(
        again.tel.status(&registry, &credential).unwrap(),
        Status::Revoked { .. }
    ));
    assert_eq!(stated(&again, &rd, &credential).as_deref(), Some("revoked"));
    let through = Observer::open_through(&held.shared, 1).unwrap();
    assert_eq!(
        stated(&through, &rd, &credential).as_deref(),
        Some("revoked")
    );
}

#[test]
fn a_mailbox_keeps_its_messages_in_its_store() {
    let shared = Shared::new(Memory::new());
    let mut stored = Stored::new(Mailbox::new(), shared.clone()).unwrap();
    for n in 0..10u8 {
        stored
            .update(|m| m.put_at("EAbc", "/receipt", &[n; 100], DT))
            .unwrap()
            .unwrap();
    }
    let mut stored = Stored::open(shared.clone(), Mailbox::open_through).unwrap();
    let held = stored.held_mut().from("EAbc", "/receipt", 7).unwrap();
    assert_eq!(
        held,
        vec![(7, vec![7; 100]), (8, vec![8; 100]), (9, vec![9; 100])]
    );
    assert_eq!(stored.held_mut().size("EAbc").unwrap(), 1000);

    // A message put now is written, and read back like the others.
    let place = stored
        .update(|m| m.put_at("EAbc", "/receipt", b"new", DT))
        .unwrap()
        .unwrap();
    assert_eq!(place, 10);
    assert_eq!(
        stored.held_mut().from("EAbc", "/receipt", 10).unwrap(),
        vec![(10, b"new".to_vec())]
    );

    // Trimmed by size, the oldest go, from memory and from the store.
    let removed = stored
        .update(|m| m.trim(DT, None, Some(503)).unwrap())
        .unwrap();
    assert_eq!(removed, 5);
    let opened = Mailbox::open(&shared).unwrap();
    assert_eq!(opened.from("EAbc", "/receipt", 0).unwrap().len(), 6);
    assert_eq!(
        opened.from("EAbc", "/receipt", 0).unwrap()[0],
        (5, vec![5; 100])
    );
}

/// A value that is wiped when it is dropped.
fn wiped<T: zeroize::ZeroizeOnDrop>(_: &T) {}

#[test]
fn secrets_are_wiped_when_they_are_dropped() {
    let salt = openkeri::keep::new_salt().unwrap();
    wiped(&openkeri::salt::raw(&salt).unwrap());
    wiped(
        &openkeri::salt::stretch(b"0123456789abcdef", "path", openkeri::salt::Tier::Test, 32)
            .unwrap(),
    );
    let (seed, _) =
        openkeri::keep::passcode("0123456789abcdefghijk", openkeri::salt::Tier::Test).unwrap();
    wiped(&seed);
    let keeper = openkeri::keep::Keeper::new(Some(&salt), openkeri::salt::Tier::Test).unwrap();
    wiped(&keeper.salt().unwrap());
    let made = openkeri::keep::Sequence::new(&salt, "stem", openkeri::salt::Tier::Test)
        .unwrap()
        .key(0, 0, true)
        .unwrap();
    wiped(&made.seed);
}
