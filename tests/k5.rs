//! Roadmap row K5: the key event log complete. Nested weighted thresholds,
//! sequence numbers to 128 bits, every kind of seal, every configuration
//! trait, the first-seen number and replay, the escrows, receipts and
//! endorsements by identifiers whose keys rotate, local and remote events,
//! and the recovery of a delegated identifier by its delegator.

use openkeri::cesr::{self, IndexedSignature};
use openkeri::event::{
    incept, incept_as, interact, receipt, rotate, rotate_as, seal, Event, Format, Inception,
    Message, Rotation,
};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::threshold::{Threshold, Weight};
use serde_json::{json, Value};

const DIGEST: &str = "EAU5dUws4ffM9jZjWs0QfXTnhJ1qk2u3IUhBwFVbFnt5";
const TIME: &str = "2026-12-06T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness(n: u8) -> Signer {
    Signer::from_seed(&[200 + n; 32], false)
}

fn commit(n: u8) -> String {
    key_digest(&signer(n).public_key())
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// An identifier whose key `k` is `signer(base + k)`. It holds what its controller knows: the
/// place its log has reached.
#[derive(Clone)]
struct Party {
    base: u8,
    k: u8,
    pre: String,
    sn: u128,
    prior: String,
    delegator: Option<String>,
}

impl Party {
    /// The inception, delegated where a delegator is given. Nothing is processed.
    fn start(base: u8, delegator: Option<&str>, config: &[&str]) -> (Self, Event) {
        let icp = incept(&Inception {
            delegator: delegator.map(String::from),
            config: config.iter().map(|c| c.to_string()).collect(),
            ..Inception::single(&signer(base).public_key(), &commit(base + 1))
        })
        .unwrap();
        let party = Self {
            base,
            k: 0,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            delegator: delegator.map(String::from),
        };
        (party, icp)
    }

    /// A new identifier, accepted into `log`.
    fn new(base: u8, log: &mut Log) -> Self {
        let (party, icp) = Self::start(base, None, &[]);
        assert_eq!(log.process(party.sign(&icp)).unwrap(), Outcome::Accepted);
        party
    }

    fn key(&self) -> Signer {
        signer(self.base + self.k)
    }

    /// The event signed by the key that signs its kind: the next key for a rotation.
    fn sign(&self, event: &Event) -> Message {
        let by = match event.ilk() {
            "rot" | "drt" => signer(self.base + self.k + 1),
            _ => self.key(),
        };
        signed(event.clone(), &by)
    }

    fn ixn(&self, data: Vec<Value>) -> Event {
        interact(&self.pre, self.sn + 1, &self.prior, data).unwrap()
    }

    /// A rotation to the committed key, committing to `signer(next)`.
    fn rot_to(&self, next: u8, data: Vec<Value>) -> Event {
        rotate(&Rotation {
            pre: self.pre.clone(),
            sn: self.sn + 1,
            prior: self.prior.clone(),
            keys: vec![signer(self.base + self.k + 1).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![commit(next)],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data,
            delegated: self.delegator.is_some(),
            config: vec![],
        })
        .unwrap()
    }

    fn rot(&self, data: Vec<Value>) -> Event {
        self.rot_to(self.base + self.k + 2, data)
    }

    /// Moves the controller's view on to `event`.
    fn step(&mut self, event: &Event) {
        if matches!(event.ilk(), "rot" | "drt") {
            self.k += 1;
        }
        self.sn = event.sn().unwrap();
        self.prior = event.said().into();
    }

    /// Signs `event`, has `log` accept it and steps on.
    fn accept(&mut self, event: &Event, log: &mut Log) {
        assert_eq!(log.process(self.sign(event)).unwrap(), Outcome::Accepted);
        self.step(event);
    }

    /// Anchors `of` in an interaction, accepted into `log`.
    fn anchor(&mut self, of: &[&Event], log: &mut Log) -> Event {
        let ixn = self.ixn(of.iter().map(|e| a_seal(e)).collect());
        self.accept(&ixn, log);
        ixn
    }
}

/// Writes the log to a store, opens it again, and holds the two to the same events in the same
/// first-seen order, the same forks and superseded events, and the same escrowed messages.
fn reopens(log: &Log) {
    use openkeri::store::{Memory, Stored};
    let stored = Stored::new(log.clone(), Memory::new()).unwrap();
    let (_, store) = stored.into_parts();
    let again = Log::open(&store).unwrap();
    assert_eq!(
        again.identifiers().collect::<Vec<_>>(),
        log.identifiers().collect::<Vec<_>>()
    );
    for pre in log.identifiers() {
        let (was, is) = (log.kel(pre).unwrap(), again.kel(pre).unwrap());
        assert_eq!(
            is.replay().map(Result::unwrap).collect::<Vec<_>>(),
            was.replay().map(Result::unwrap).collect::<Vec<_>>(),
            "{pre}"
        );
        assert_eq!(is.state(), was.state(), "{pre}");
        assert_eq!(is.forks(), was.forks(), "{pre}");
        assert_eq!(is.superseded(), was.superseded(), "{pre}");
        assert_eq!(again.owns(pre), log.owns(pre));
    }
    let mut waiting = (again.escrowed().to_vec(), log.escrowed().to_vec());
    let order = |e: &openkeri::kel::Escrowed| e.message.encode_bytes().unwrap();
    waiting.0.sort_by_key(order);
    waiting.1.sort_by_key(order);
    assert_eq!(waiting.0, waiting.1);
}

fn a_seal(event: &Event) -> Value {
    seal(event.pre(), event.sn().unwrap(), event.said())
}

// ---- thresholds ----

#[test]
fn a_weight_may_stand_over_a_list_of_weights() {
    // The specification's example: two clauses over nine keys.
    let written = json!([
        [{"1/2": ["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}],
        ["1/2", {"1/2": ["1", "1"]}]
    ]);
    let threshold = Threshold::from_json(&written).unwrap();
    assert_eq!(threshold.to_json(), written);
    assert!(threshold.fits(9) && !threshold.fits(8));
    let Threshold::Weighted(clauses) = &threshold else {
        panic!()
    };
    assert_eq!(clauses[0][0], Weight::Group((1, 2), vec![(1, 2); 3]));
    assert_eq!(clauses[0][1], Weight::Key(1, 2));
    // Two of the first three keys earn a half, key 3 a half; key 6 a half and one of keys 7 and 8 a half.
    assert!(threshold.satisfied_by(&[0, 2, 3, 6, 8]));
    // One of the first three keys does not earn the group's half.
    assert!(!threshold.satisfied_by(&[0, 3, 6, 8]));
    // The second clause is not met without key 6.
    assert!(!threshold.satisfied_by(&[0, 1, 3, 4, 7, 8]));
    assert!(threshold.satisfied_by(&[0, 1, 4, 6, 7]));

    // A second layer, a group that cannot reach one, and a map of two weights are refused.
    for bad in [
        json!([[{"1": [{"1": ["1"]}]}]]),
        json!([[{"1": ["1/2", "1/4"]}]]),
        json!([[{"1/2": ["1"], "1/3": ["1"]}, "1/2"]]),
        json!([[{"1": []}]]),
    ] {
        assert!(Threshold::from_json(&bad).is_err(), "{bad}");
    }
}

#[test]
fn a_log_under_a_nested_threshold_counts_a_group_as_one_weight() {
    // Key 0 holds a half; keys 1 and 2 are one contributor's two devices, either of which earns the other half.
    let threshold = Threshold::from_json(&json!([["1/2", {"1/2": ["1", "1"]}]])).unwrap();
    let terms = Inception {
        keys: (1..=3).map(|n| signer(n).public_key()).collect(),
        threshold: threshold.clone(),
        next: (4..=6).map(commit).collect(),
        next_threshold: threshold,
        ..Inception::single("", "")
    };
    for format in [Format::V1, Format::v2(Kind::Cesr)] {
        let icp = incept_as(&terms, format).unwrap();
        let by = |ns: &[u8]| {
            let signatures = ns
                .iter()
                .map(|n| signer(*n).sign_indexed(&icp.raw, *n as u32 - 1))
                .collect();
            Message::new(icp.clone(), signatures)
        };
        // The two devices alone earn one half.
        let refused = Log::new().process(by(&[2, 3])).unwrap_err();
        assert!(refused.0.contains("signing threshold"), "{refused}");
        let mut log = Log::new();
        let bytes = by(&[1, 3]).encode_bytes().unwrap();
        assert_eq!(log.process_bytes(&bytes).unwrap(), [Outcome::Accepted]);
        assert_eq!(
            log.kel(icp.pre()).unwrap().state().unwrap().threshold,
            terms.threshold
        );
        reopens(&log);
    }
}

#[test]
fn rotations_may_add_keys_hold_keys_back_and_keep_keys_that_only_rotate() {
    // Inception commits to keys 2, 3 and 4, any one of which may rotate.
    let icp = incept(&Inception {
        next: vec![commit(2), commit(3), commit(4)],
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();

    // Custodial and augmented at once: key 2 was committed to and keeps the authority to rotate,
    // with a weight of 0 for signing; key 9 was never committed to and holds all the signing
    // weight. Key 3 is held in reserve: it is committed to again and not used.
    let rot = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(2).public_key(), signer(9).public_key()],
        threshold: Threshold::from_json(&json!(["0", "1"])).unwrap(),
        next: vec![commit(3), commit(5)],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    // Key 2 names its place in the committed list; key 9 has none.
    let revealing = IndexedSignature {
        ondex: Some(0),
        ..signer(2).sign_indexed(&rot.raw, 0)
    };
    let added = IndexedSignature {
        ondex: None,
        ..signer(9).sign_indexed(&rot.raw, 1)
    };
    // The added key alone reveals nothing that was committed to.
    assert!(log
        .clone()
        .process(Message::new(rot.clone(), vec![added.clone()]))
        .is_err());
    assert_eq!(
        log.process(Message::new(rot.clone(), vec![revealing, added]))
            .unwrap(),
        Outcome::Accepted
    );
    // The key with weight 0 signs nothing on its own; the added key does.
    let ixn = interact(icp.pre(), 2, rot.said(), vec![]).unwrap();
    assert!(log
        .clone()
        .process(signed(ixn.clone(), &signer(2)))
        .is_err());
    let by_added = Message::new(ixn.clone(), vec![signer(9).sign_indexed(&ixn.raw, 1)]);
    assert_eq!(log.process(by_added).unwrap(), Outcome::Accepted);

    // The reserved key 3 rotates later, and commits to nothing: the identifier is abandoned.
    let last = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 3,
        prior: ixn.said().into(),
        keys: vec![signer(3).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![],
        next_threshold: Threshold::Simple(0),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    assert_eq!(
        log.process(signed(last.clone(), &signer(3))).unwrap(),
        Outcome::Accepted
    );
    assert!(!log.kel(icp.pre()).unwrap().state().unwrap().transferable());
    let after = interact(icp.pre(), 4, last.said(), vec![]).unwrap();
    let refused = log.process(signed(after, &signer(3))).unwrap_err();
    assert!(refused.0.contains("abandoned"), "{refused}");
    reopens(&log);
}

// ---- sequence numbers ----

#[test]
fn a_sequence_number_runs_to_128_bits() {
    let top = u128::MAX;
    assert_eq!(cesr::number_of(&cesr::number(top)).unwrap(), top);
    let ixn = interact(DIGEST, top, DIGEST, vec![]).unwrap();
    assert_eq!(ixn.sn().unwrap(), top);
    assert_eq!(Event::parse(&ixn.text()).unwrap().sn().unwrap(), top);
    // In the CESR-native form too, and in a seal.
    let native = ixn.reformat(Format::v2(Kind::Cesr)).unwrap();
    let read = Event::from_bytes(Kind::Cesr, &native.raw).unwrap();
    assert_eq!(read.sn().unwrap(), top);
    let sealed = Seal::event(DIGEST, top, DIGEST).unwrap();
    assert_eq!(Seal::read(&sealed.to_json()).unwrap(), sealed);
    // One more bit is refused.
    let over = ixn
        .text()
        .replace(&format!("{top:x}"), &format!("1{:032x}", 0));
    assert!(Event::parse(&over).is_err());
    assert!(Seal::read(&json!({ "s": format!("1{:032x}", 0), "d": DIGEST })).is_err());
}

// ---- seals ----

#[test]
fn every_kind_of_seal_is_built_read_anchored_and_found() {
    let mut log = Log::new();
    let mut other = Party::new(40, &mut log);
    let rot = other.rot(vec![]);
    other.accept(&rot, &mut log);
    let ixn = other.ixn(vec![]);
    other.accept(&ixn, &mut log);

    let backer = witness(1).public_key();
    let seals = [
        Seal::digest(DIGEST).unwrap(),
        Seal::root(DIGEST).unwrap(),
        Seal::source(1, rot.said()).unwrap(),
        Seal::event(&other.pre, 2, ixn.said()).unwrap(),
        Seal::last(&other.pre).unwrap(),
        Seal::backer(&backer, DIGEST).unwrap(),
        Seal::typed("YCSMTCAA", DIGEST).unwrap(),
    ];
    for seal in &seals {
        assert_eq!(&Seal::read(&seal.to_json()).unwrap(), seal);
    }
    // A value of the wrong type, labels of no kind, and labels out of order are not seals.
    assert!(Seal::digest(&backer).is_err());
    assert!(Seal::typed("XCSMTCAA", DIGEST).is_err());
    assert!(Seal::read(&json!({ "d": DIGEST, "x": "1" })).is_err());
    let swapped = json!({ "d": DIGEST, "s": "1" });
    assert!(Seal::misordered(&swapped));
    assert!(Seal::read(&swapped).unwrap_err().0.contains("out of order"));

    // One event anchors all seven; the log finds each.
    let mut party = Party::new(1, &mut log);
    let anchoring = party.ixn(seals.iter().map(Seal::to_json).collect());
    party.accept(&anchoring, &mut log);
    let kel = log.kel(&party.pre).unwrap();
    assert_eq!(kel.seals().count(), 7);
    for seal in &seals {
        assert_eq!(kel.find_seal(seal).unwrap(), Some(1));
    }
    assert_eq!(
        kel.find_seal(&Seal::digest(rot.said()).unwrap()).unwrap(),
        None
    );

    // A key event seal names its event; a source event seal does within the log its context
    // gives; a latest establishment event seal names the rotation, not the interaction after it.
    assert_eq!(log.resolve(&seals[3]).unwrap().unwrap().said(), ixn.said());
    assert_eq!(
        log.resolve_for(&other.pre, &seals[2])
            .unwrap()
            .unwrap()
            .said(),
        rot.said()
    );
    assert_eq!(log.resolve(&seals[4]).unwrap().unwrap().said(), rot.said());
    assert!(log
        .resolve(&Seal::event(&other.pre, 2, rot.said()).unwrap())
        .unwrap()
        .is_none());

    // An event whose seal is out of order is refused.
    let bad = party.ixn(vec![swapped]);
    let refused = log.process(party.sign(&bad)).unwrap_err();
    assert!(refused.0.contains("out of order"), "{refused}");

    // As attachments: every kind under its own count code of the version 2.00 table.
    let v2 = anchoring.reformat(Format::v2(Kind::Json)).unwrap();
    let mut message = Message::new(v2, vec![]);
    message.seals = seals.to_vec();
    let bytes = message.encode_bytes().unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    for code in ["-QAL", "-RAL", "-SAR", "-TAc", "-UAL", "-VAW", "-WAN"] {
        assert!(text.contains(code), "{code} in {text}");
    }
    let read = Message::parse_bytes(&bytes).unwrap();
    // The source couple is read as the source of the event; the rest stay seals.
    assert_eq!(read[0].seal_source, Some((1, rot.said().to_string())));
    let rest: Vec<Seal> = seals
        .iter()
        .filter(|s| s.letter() != 'S')
        .cloned()
        .collect();
    assert_eq!(read[0].seals, rest);
    // The version 1.00 table has a code for the couple and the triple alone.
    let mut v1 = Message::new(anchoring.clone(), vec![]);
    v1.seals = vec![seals[3].clone()];
    assert!(v1.encode().unwrap().contains("-IAB"));
    assert_eq!(
        Message::parse_stream(&v1.encode().unwrap()).unwrap()[0].seals,
        v1.seals
    );
    v1.seals = vec![seals[0].clone()];
    assert!(v1.encode().is_err());
    reopens(&log);
}

// ---- configuration traits and backer lists ----

#[test]
fn each_configuration_trait_binds_the_log_that_states_it() {
    // EO: establishment events only.
    let mut log = Log::new();
    let (mut eo, icp) = Party::start(1, None, &["EO"]);
    eo.accept(&icp, &mut log);
    let ixn = eo.ixn(vec![]);
    let refused = log.process(eo.sign(&ixn)).unwrap_err();
    assert!(refused.0.contains("establishment events only"), "{refused}");
    let rot = eo.rot(vec![]);
    eo.accept(&rot, &mut log);

    // DND: the log delegates nothing, though it anchors the seal.
    let (mut dnd, icp) = Party::start(10, None, &["DND"]);
    dnd.accept(&icp, &mut log);
    let (child, dip) = Party::start(20, Some(&dnd.pre), &[]);
    dnd.anchor(&[&dip], &mut log);
    let refused = log.process(child.sign(&dip)).unwrap_err();
    assert!(refused.0.contains("does not delegate"), "{refused}");

    // DID: a validator may treat a delegate as its delegator, and so on up while each says so.
    let (mut root, icp) = Party::start(30, None, &["DID"]);
    root.accept(&icp, &mut log);
    let (mut middle, dip) = Party::start(40, Some(&root.pre), &["DID"]);
    root.anchor(&[&dip], &mut log);
    middle.accept(&dip, &mut log);
    let (mut leaf, dip) = Party::start(50, Some(&middle.pre), &[]);
    middle.anchor(&[&dip], &mut log);
    leaf.accept(&dip, &mut log);
    assert_eq!(log.principal(&leaf.pre).unwrap(), root.pre);
    assert_eq!(log.principal(&root.pre).unwrap(), root.pre);
    // Without the trait a delegate stands for itself.
    let mut plain = Party::new(60, &mut log);
    let (mut under, dip) = Party::start(70, Some(&plain.pre), &[]);
    plain.anchor(&[&dip], &mut log);
    under.accept(&dip, &mut log);
    assert_eq!(log.principal(&under.pre).unwrap(), under.pre);

    // The traits of an inception are not a rotation's to state.
    let v2 = Format::v2(Kind::Json);
    let stating = |traits: &[&str], data: Vec<Value>, adds: Vec<String>, party: &Party| {
        rotate_as(
            &Rotation {
                pre: party.pre.clone(),
                sn: party.sn + 1,
                prior: party.prior.clone(),
                keys: vec![signer(party.base + party.k + 1).public_key()],
                threshold: Threshold::Simple(1),
                next: vec![commit(party.base + party.k + 2)],
                next_threshold: Threshold::Simple(1),
                witness_threshold: adds.len() as u64,
                cuts: vec![],
                adds,
                data,
                delegated: false,
                config: traits.iter().map(|t| t.to_string()).collect(),
            },
            v2,
        )
        .unwrap()
    };
    let late = stating(&["EO"], vec![], vec![], &plain);
    let refused = log.process(plain.sign(&late)).unwrap_err();
    assert!(refused.0.contains("inception only"), "{refused}");

    // RB: each backer the event names has a registrar backer seal in it. NRB after RB wins, and
    // the backers are witnesses again.
    let backer = witness(1).public_key();
    let receipted = |event: &Event, party: &Party| {
        let mut message = party.sign(event);
        message.witness_signatures = vec![witness(1).sign_indexed(&event.raw, 0)];
        message
    };
    let bare = stating(&["RB"], vec![], vec![backer.clone()], &plain);
    let refused = log.process(receipted(&bare, &plain)).unwrap_err();
    assert!(refused.0.contains("registrar backer seal"), "{refused}");
    let both = stating(&["RB", "NRB"], vec![], vec![backer.clone()], &plain);
    let mut witnessed = log.clone();
    witnessed.process(receipted(&both, &plain)).unwrap();
    let state = |log: &Log| log.kel(&plain.pre).unwrap().state().unwrap().clone();
    assert!(!state(&witnessed).registrar_backers);
    let sealed = vec![Seal::backer(&backer, DIGEST).unwrap().to_json()];
    let registered = stating(&["NRB", "RB"], sealed, vec![backer.clone()], &plain);
    log.process(receipted(&registered, &plain)).unwrap();
    assert!(state(&log).registrar_backers);
    assert_eq!(state(&log).witnesses, [backer]);
    reopens(&log);
}

#[test]
fn a_backer_is_removed_or_added_once_and_an_addition_already_there_is_skipped() {
    let [w1, w2, w3] = [1, 2, 3].map(|n| witness(n).public_key());
    let icp = incept(&Inception {
        witnesses: vec![w1.clone(), w2.clone()],
        witness_threshold: 1,
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let mut first = signed(icp.clone(), &signer(1));
    first.witness_signatures = vec![witness(1).sign_indexed(&icp.raw, 0)];
    let mut log = Log::new();
    log.process(first).unwrap();
    let rotation = |cuts: &[&String], adds: &[&String]| {
        let event = rotate(&Rotation {
            pre: icp.pre().into(),
            sn: 1,
            prior: icp.said().into(),
            keys: vec![signer(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![commit(3)],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 1,
            cuts: cuts.iter().map(|w| w.to_string()).collect(),
            adds: adds.iter().map(|w| w.to_string()).collect(),
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        // Witness 2 receipts by its key, wherever it now stands in the list.
        let mut message = signed(event.clone(), &signer(2));
        message.receipts = vec![(w2.clone(), witness(2).sign(&event.raw))];
        message
    };
    let twice = |label: &str, m: Message| {
        let refused = log.clone().process(m).unwrap_err();
        assert!(
            refused.0.contains(&format!("twice in '{label}'")),
            "{refused}"
        );
    };
    twice("br", rotation(&[&w1, &w1], &[]));
    twice("ba", rotation(&[], &[&w3, &w3]));
    // Witness 2 is already there and is skipped; witness 1 is removed first, so it is added at the end.
    assert_eq!(
        log.process(rotation(&[&w1], &[&w2, &w3, &w1])).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(
        log.kel(icp.pre()).unwrap().state().unwrap().witnesses,
        [w2, w3, w1]
    );
    reopens(&log);
}

#[test]
fn a_delegated_inception_and_an_interaction_are_held_to_their_fields() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let (_, dip) = Party::start(20, Some(&party.pre), &[]);
    let ixn = party.ixn(vec![]);
    for event in [dip, ixn] {
        assert!(Event::parse(&event.text()).is_ok());
        let fields: Vec<(String, Value)> = event
            .ked
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let remade = |fields: Vec<(String, Value)>| {
            let body: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{}:{v}", json!(k)))
                .collect();
            let text = format!("{{{}}}", body.join(","));
            let sized = format!("{:06x}", text.len());
            format!("{}{sized}{}", &text[..16], &text[22..])
        };
        let mut extra = fields.clone();
        extra.push(("x".into(), json!("anything")));
        let refused = Event::parse(&remade(extra)).unwrap_err();
        assert!(refused.0.contains("fields"), "{refused}");
        let mut swapped = fields.clone();
        let last = swapped.len() - 1;
        swapped.swap(last, last - 1);
        assert!(Event::parse(&remade(swapped))
            .unwrap_err()
            .0
            .contains("fields"));
    }
    reopens(&log);
}

// ---- first seen ----

#[test]
fn each_accepted_event_has_a_first_seen_number_and_the_log_replays_in_that_order() {
    let mut log = Log::new();
    log.set_time(TIME).unwrap();
    assert!(log.set_time("yesterday").is_err());
    let mut party = Party::new(1, &mut log);
    let one = party.ixn(vec![]);
    let recovery = party.rot(vec![]);
    party.accept(&one, &mut log);
    let two = party.ixn(vec![]);
    party.accept(&two, &mut log);
    // The rotation at sequence number 1 supersedes both interactions.
    assert_eq!(
        log.process(signed(recovery.clone(), &signer(2))).unwrap(),
        Outcome::Recovered(2)
    );
    let kel = log.kel(&party.pre).unwrap();
    let order: Vec<(u128, u128, String)> = kel
        .replay()
        .map(Result::unwrap)
        .map(|(number, m)| (number, m.event.sn().unwrap(), m.event.ilk().to_string()))
        .collect();
    assert_eq!(
        order,
        [(0, 0, "icp"), (1, 1, "ixn"), (2, 2, "ixn"), (3, 1, "rot")].map(|(n, sn, ilk)| (
            n,
            sn,
            ilk.to_string()
        ))
    );
    assert_eq!(kel.first_seen(two.said()).unwrap(), Some(2));
    assert_eq!(kel.first_seen(recovery.said()).unwrap(), Some(3));
    assert_eq!(kel.first_seen(DIGEST).unwrap(), None);
    // What it superseded stays out: seen once, it is not a fork and does not come back.
    let refused = log.process(signed(one.clone(), &signer(1))).unwrap_err();
    assert!(refused.0.contains("supersede"), "{refused}");
    assert!(!log.kel(&party.pre).unwrap().is_duplicitous());

    // A replay carries each event's first-seen number and time as an attachment.
    let sent: Vec<Message> = log
        .kel(&party.pre)
        .unwrap()
        .replay_messages(0)
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    let text = sent[3].encode().unwrap();
    assert!(text.contains("-EAB") && text.contains("1AAG2026-12-06T10c00c00d000000p00c00"));
    let read = &Message::parse_stream(&text).unwrap()[0];
    assert_eq!(read.first_seen, Some((3, TIME.to_string())));
    // A log that takes the replay in gives its own numbers: it never saw the superseded events.
    let mut other = Log::new();
    for message in [&sent[0], &sent[3]] {
        other.process_stream(&message.encode().unwrap()).unwrap();
    }
    let theirs = other.kel(&party.pre).unwrap();
    assert_eq!(theirs.first_seen(recovery.said()).unwrap(), Some(1));
    assert!(theirs
        .replay_messages(0)
        .map(Result::unwrap)
        .collect::<Vec<_>>()
        .iter()
        .all(|m| m.first_seen.is_none()));
    reopens(&log);
}

// ---- escrows ----

#[test]
fn an_event_that_arrives_early_waits_for_the_one_before_it() {
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, None, &[]);
    let first = party.sign(&icp);
    party.step(&icp);
    let one = party.ixn(vec![]);
    let second = party.sign(&one);
    party.step(&one);
    let two = party.ixn(vec![]);
    let third = party.sign(&two);

    // Strictly, each is refused; received, each waits.
    assert!(log.process(third.clone()).is_err());
    for message in [third, second] {
        assert_eq!(
            log.receive(message, Source::Remote).unwrap(),
            Outcome::Escrowed(Escrow::OutOfOrder)
        );
    }
    assert_eq!(log.escrowed().len(), 2);
    assert!(log.kel(&party.pre).is_none());
    // The inception arrives, and the two that waited follow it in.
    assert_eq!(
        log.receive(first, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
    assert_eq!(log.kel(&party.pre).unwrap().state().unwrap().sn, 2);

    // An event nothing can cure is refused and not held: no signature, or one that does not verify.
    let three = interact(&party.pre, 3, two.said(), vec![]).unwrap();
    assert!(log
        .receive(Message::new(three.clone(), vec![]), Source::Remote)
        .is_err());
    assert!(log
        .receive(signed(three.clone(), &signer(9)), Source::Remote)
        .is_err());
    assert!(log.escrowed().is_empty());

    // The escrow has a limit, and the caller drops what has waited too long.
    log.escrow_limit = 1;
    let far = |sn| {
        signed(
            interact(&party.pre, sn, two.said(), vec![]).unwrap(),
            &signer(1),
        )
    };
    assert_eq!(
        log.receive(far(7), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    let refused = log.receive(far(8), Source::Remote).unwrap_err();
    assert!(refused.0.contains("escrow is full"), "{refused}");
    log.retain_escrowed(|held| held.reason != Escrow::OutOfOrder);
    assert!(log.escrowed().is_empty());
    reopens(&log);
}

#[test]
fn an_event_with_too_few_signatures_waits_for_more() {
    let icp = incept(&Inception {
        keys: vec![signer(1).public_key(), signer(2).public_key()],
        threshold: Threshold::Simple(2),
        next: vec![commit(3), commit(4)],
        next_threshold: Threshold::Simple(2),
        ..Inception::single("", "")
    })
    .unwrap();
    let by = |n: u8| {
        Message::new(
            icp.clone(),
            vec![signer(n).sign_indexed(&icp.raw, n as u32 - 1)],
        )
    };
    let mut log = Log::new();
    assert!(log.process(by(1)).is_err());
    assert_eq!(
        log.receive(by(1), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlySigned)
    );
    // The same signature again changes nothing.
    assert_eq!(
        log.receive(by(1), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlySigned)
    );
    assert_eq!(log.escrowed().len(), 1);
    // A signature that does not verify is refused, and the event that waits is left as it was.
    let mut forged = by(2);
    forged.signatures[0].raw = signer(9).sign(&icp.raw);
    assert!(log.receive(forged, Source::Remote).is_err());
    assert_eq!(log.escrowed()[0].message.signatures.len(), 1);
    // The second signature arrives on a receipt message, which names the event and is signed over it.
    let mut on_receipt = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    on_receipt.signatures = by(2).signatures;
    assert_eq!(
        log.receive(on_receipt, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
    assert_eq!(
        log.kel(icp.pre())
            .unwrap()
            .message_at(0)
            .unwrap()
            .unwrap()
            .signatures
            .len(),
        2
    );

    // A rotation that reveals too few of the committed keys waits the same way.
    let rot = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(3).public_key(), signer(4).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![commit(5)],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let by = |n: u8| {
        Message::new(
            rot.clone(),
            vec![signer(n).sign_indexed(&rot.raw, n as u32 - 3)],
        )
    };
    assert_eq!(
        log.receive(by(3), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlySigned)
    );
    assert_eq!(
        log.receive(by(4), Source::Remote).unwrap(),
        Outcome::Accepted
    );
    reopens(&log);
}

#[test]
fn receipts_wait_for_their_event_and_an_event_waits_for_its_receipts() {
    let witnesses: Vec<String> = (1..=3).map(|n| witness(n).public_key()).collect();
    let icp = incept(&Inception {
        witnesses,
        witness_threshold: 2,
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let receipt_by = |n: u8| {
        let mut message = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
        message.witness_signatures = vec![witness(n).sign_indexed(&icp.raw, n as u32 - 1)];
        message
    };
    let mut log = Log::new();
    // A receipt for an event the log has not seen: refused strictly, held when received.
    assert!(log.process(receipt_by(1)).is_err());
    assert_eq!(
        log.receive(receipt_by(1), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Receipt)
    );
    // The event arrives with no receipts and waits for them. The receipt that waited joins it at once.
    assert_eq!(
        log.receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    assert_eq!(
        log.receive(receipt_by(1), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    // A receipt that does not verify is refused and spoils nothing.
    let mut forged = receipt_by(2);
    forged.witness_signatures[0].raw = witness(3).sign(&icp.raw);
    assert!(log.receive(forged, Source::Remote).is_err());
    // The second receipt meets the threshold: the event is accepted and the escrows empty.
    assert_eq!(
        log.receive(receipt_by(2), Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty(), "{:?}", log.escrowed());
    // A third, late, is added to the event the log holds.
    assert_eq!(
        log.receive(receipt_by(3), Source::Remote).unwrap(),
        Outcome::Receipted(1)
    );
    let held = log
        .kel(icp.pre())
        .unwrap()
        .message_at(0)
        .unwrap()
        .unwrap()
        .into_owned();
    assert_eq!(held.witness_signatures.len(), 3);
    // A second copy of the event brings a signature the log already has: nothing is added.
    assert_eq!(
        log.receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Duplicate
    );
    reopens(&log);
}

#[test]
fn a_delegated_event_waits_for_its_delegators_seal() {
    let mut log = Log::new();
    let (delegator, icp) = Party::start(1, None, &[]);
    let (mut child, dip) = Party::start(20, Some(&delegator.pre), &[]);
    // Neither the delegator's log nor its seal is held yet.
    assert_eq!(
        log.receive(child.sign(&dip), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    let mut delegator = delegator;
    delegator.accept(&icp, &mut log);
    assert_eq!(log.escrowed()[0].reason, Escrow::Delegation);
    // The delegator anchors it, and the delegated inception follows.
    let anchoring = delegator.anchor(&[&dip], &mut log);
    assert!(log.escrowed().is_empty());
    child.step(&dip);
    assert_eq!(
        log.kel(&child.pre).unwrap().state().unwrap().delegator,
        Some(delegator.pre.clone())
    );

    // The event is kept with the place of the delegator's event that anchors it, as a seal
    // source couple, though it came without one: whoever takes the log from here finds it.
    let held = log
        .kel(&child.pre)
        .unwrap()
        .message_at(0)
        .unwrap()
        .unwrap()
        .into_owned();
    assert_eq!(held.seal_source, Some((1, anchoring.said().to_string())));
    assert!(held.encode().unwrap().contains("-GAB"));
    // A receipt may carry the seal source too. It is checked in the delegator's log, and the
    // same couple adds nothing to the event.
    let mut sealed = Message::new(receipt(&child.pre, 0, dip.said()).unwrap(), vec![]);
    sealed.seal_source = Some((1, anchoring.said().to_string()));
    let text = sealed.encode().unwrap();
    assert!(text.contains("-GAB"));
    assert_eq!(log.process_stream(&text).unwrap(), [Outcome::Receipted(0)]);
    // One that points at an event that does not seal it is refused; so is a couple on a receipt
    // of an event that has no delegator.
    let mut wrong = Message::new(receipt(&child.pre, 0, dip.said()).unwrap(), vec![]);
    wrong.seals = vec![Seal::event(&delegator.pre, 0, icp.said()).unwrap()];
    assert!(log
        .process(wrong.clone())
        .unwrap_err()
        .0
        .contains("does not seal"));
    wrong.seals = vec![Seal::event(&delegator.pre, 1, anchoring.said()).unwrap()];
    assert_eq!(log.process(wrong).unwrap(), Outcome::Receipted(1));
    let mut stray = Message::new(receipt(&delegator.pre, 0, icp.said()).unwrap(), vec![]);
    stray.seal_source = Some((1, anchoring.said().to_string()));
    assert!(log.process(stray).is_err());
    reopens(&log);
}

// ---- endorsements ----

#[test]
fn a_validator_whose_keys_rotate_endorses_an_event_under_the_keys_it_held() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let icp = log
        .kel(&party.pre)
        .unwrap()
        .event_at(0)
        .unwrap()
        .unwrap()
        .into_owned();

    // The validator's own log is not held yet: its endorsement waits.
    let (mut validator, validator_icp) = Party::start(60, None, &[]);
    let validator_pre = validator.pre.clone();
    let endorsing = |at: Option<(u128, String)>, by: &Signer| {
        let mut message = Message::new(receipt(&party.pre, 0, icp.said()).unwrap(), vec![]);
        message.endorse(
            validator_pre.clone(),
            at,
            vec![by.sign_indexed(&icp.raw, 0)],
        );
        message
    };
    let first = endorsing(Some((0, validator_icp.said().to_string())), &signer(60));
    // On the wire it is a group that names the signer and the event whose keys signed.
    let text = first.encode().unwrap();
    assert!(text.contains(&format!("-FAB{}", validator.pre)));
    assert_eq!(Message::parse_stream(&text).unwrap()[0], first);
    assert!(log.process(first.clone()).is_err());
    assert_eq!(
        log.receive(first.clone(), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Endorsement)
    );
    assert!(!log.endorsed_by(&party.pre, 0, &validator.pre).unwrap());
    log.process(validator.sign(&validator_icp)).unwrap();
    assert!(log.escrowed().is_empty());
    assert!(log.endorsed_by(&party.pre, 0, &validator.pre).unwrap());

    // The validator rotates. Its old endorsement still holds, under the keys of its inception.
    let rot = validator.rot(vec![]);
    validator.accept(&rot, &mut log);
    assert!(log.endorsed_by(&party.pre, 0, &validator.pre).unwrap());
    // A new one under the rotated key may name no event: it is checked against the latest
    // establishment event the log holds, and kept under that event's name.
    let latest = endorsing(None, &signer(61));
    let text = latest.encode().unwrap();
    assert!(text.contains(&format!("-HAB{}", validator.pre)));
    assert_eq!(log.process_stream(&text).unwrap(), [Outcome::Receipted(1)]);
    let held = log
        .kel(&party.pre)
        .unwrap()
        .endorsements_at(0)
        .unwrap()
        .to_vec();
    assert_eq!(held.len(), 2);
    assert_eq!(held[1].at, Some((1, rot.said().to_string())));
    // The same signature under the rotation's name is the one the log has.
    let named = endorsing(Some((1, rot.said().to_string())), &signer(61));
    assert_eq!(log.process(named).unwrap(), Outcome::Receipted(0));

    // The old key under the new event does not verify; nor does an event that is not the
    // validator's establishment event at that number.
    let stale = endorsing(Some((1, rot.said().to_string())), &signer(60));
    assert!(log
        .process(stale)
        .unwrap_err()
        .0
        .contains("does not verify"));
    let misnamed = endorsing(Some((1, validator_icp.said().to_string())), &signer(61));
    assert!(log.process(misnamed).is_err());

    // The version 1.00 table also has receipt quadruples; they read as the same endorsement.
    let quadruple = format!(
        "{}-DAB{}{}{}{}",
        receipt(&party.pre, 0, icp.said()).unwrap().text(),
        validator.pre,
        cesr::number(0),
        validator_icp.said(),
        signer(60).sign_indexed(&icp.raw, 0).encode().unwrap()
    );
    assert_eq!(Message::parse_stream(&quadruple).unwrap()[0], first);

    // Under the version 2.00 table the groups are `-X` and `-Y`.
    let v2 = icp.reformat(Format::v2(Kind::Json)).unwrap();
    let mut message = signed(v2.clone(), &signer(1));
    message.endorse(
        validator.pre.clone(),
        Some((1, rot.said().to_string())),
        vec![signer(61).sign_indexed(&v2.raw, 0)],
    );
    message.endorse(
        validator.pre.clone(),
        None,
        vec![signer(61).sign_indexed(&v2.raw, 0)],
    );
    let bytes = message.encode_bytes().unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.contains("-XAz") && text.contains("-YAi"), "{text}");
    assert_eq!(Message::parse_bytes(&bytes).unwrap()[0], message);

    // An endorsement that arrives with the event is checked with it, and replayed with it: a
    // controller can hand a validator back its own signed endorsement.
    let mut other = Log::new();
    other.process(validator.clone_log_messages(&log)).unwrap();
    let held = log
        .kel(&party.pre)
        .unwrap()
        .message_at(0)
        .unwrap()
        .unwrap()
        .into_owned();
    assert_eq!(held.endorsements.len(), 2);
    let replayed = held.encode().unwrap();
    assert_eq!(
        other.process_stream(&replayed).unwrap(),
        [Outcome::Accepted]
    );
    // The validator's rotation is not in that log yet: the endorsement under it waits.
    assert_eq!(
        other
            .kel(&party.pre)
            .unwrap()
            .endorsements_at(0)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(other.escrowed()[0].reason, Escrow::Endorsement);
    other
        .process(
            log.kel(&validator.pre)
                .unwrap()
                .message_at(1)
                .unwrap()
                .unwrap()
                .into_owned(),
        )
        .unwrap();
    assert!(other.escrowed().is_empty());
    assert_eq!(
        other
            .kel(&party.pre)
            .unwrap()
            .endorsements_at(0)
            .unwrap()
            .len(),
        2
    );

    // A receipt couple by a key that is no witness is an endorsement too, and is verified.
    let by_key = |signature: Vec<u8>| {
        let mut message = Message::new(receipt(&party.pre, 0, icp.said()).unwrap(), vec![]);
        message.receipts = vec![(witness(5).public_key(), signature)];
        message
    };
    assert!(log.process(by_key(witness(6).sign(&icp.raw))).is_err());
    assert_eq!(
        log.process(by_key(witness(5).sign(&icp.raw))).unwrap(),
        Outcome::Receipted(1)
    );
    reopens(&log);
}

impl Party {
    /// The inception of this party as `log` holds it.
    fn clone_log_messages(&self, log: &Log) -> Message {
        log.kel(&self.pre)
            .unwrap()
            .message_at(0)
            .unwrap()
            .unwrap()
            .into_owned()
    }
}

// ---- local and remote ----

#[test]
fn a_validator_takes_the_events_it_has_a_part_in_from_a_local_source_only() {
    // A controller: its own events come from itself.
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, None, &[]);
    log.own(&party.pre);
    let refused = log.process(party.sign(&icp)).unwrap_err();
    assert!(refused.0.contains("local source"), "{refused}");
    assert_eq!(
        log.receive(party.sign(&icp), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Misfit)
    );
    // The same event from a local source is accepted, and nothing waits.
    assert_eq!(
        log.receive(party.sign(&icp), Source::Local).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
    party.step(&icp);
    let ixn = party.ixn(vec![]);
    assert_eq!(
        log.process_local(party.sign(&ixn)).unwrap(),
        Outcome::Accepted
    );
    // An identifier the validator has no part in is taken from anywhere.
    Party::new(30, &mut log);

    // A witness: it takes a local event on the controller's signatures, before any receipt exists,
    // and does not take the event from a remote source.
    let witnesses: Vec<String> = (1..=3).map(|n| witness(n).public_key()).collect();
    let icp = incept(&Inception {
        witnesses: witnesses.clone(),
        witness_threshold: 2,
        ..Inception::single(&signer(40).public_key(), &commit(41))
    })
    .unwrap();
    let mut at_witness = Log::new();
    at_witness.own(&witnesses[0]);
    assert_eq!(
        at_witness
            .receive(signed(icp.clone(), &signer(40)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::Misfit)
    );
    assert_eq!(
        at_witness
            .receive(signed(icp.clone(), &signer(40)), Source::Local)
            .unwrap(),
        Outcome::Accepted
    );
    // Any other validator waits for the receipts.
    assert_eq!(
        Log::new()
            .receive(signed(icp.clone(), &signer(40)), Source::Local)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );

    // A delegator: it approves a delegated event that reached it locally.
    let mut at_delegator = Log::new();
    let (mut delegator, icp) = Party::start(50, None, &[]);
    at_delegator.own(&delegator.pre);
    at_delegator.process_local(delegator.sign(&icp)).unwrap();
    delegator.step(&icp);
    let (child, dip) = Party::start(60, Some(&delegator.pre), &[]);
    assert_eq!(
        at_delegator
            .receive(child.sign(&dip), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::Misfit)
    );
    // Locally it verifies and waits for the delegator's own seal, which is the approval.
    assert_eq!(
        at_delegator
            .receive(child.sign(&dip), Source::Local)
            .unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    let approval = delegator.ixn(vec![a_seal(&dip)]);
    at_delegator
        .process_local(delegator.sign(&approval))
        .unwrap();
    assert!(at_delegator.escrowed().is_empty());
    assert!(at_delegator.kel(&child.pre).is_some());
    reopens(&log);
}

// ---- recovery of a delegated identifier ----

/// A delegator and its delegate, the delegated inception anchored and accepted.
fn delegation(log: &mut Log) -> (Party, Party) {
    let mut delegator = Party::new(1, log);
    let (mut child, dip) = Party::start(20, Some(&delegator.pre), &[]);
    delegator.anchor(&[&dip], log);
    child.accept(&dip, log);
    (delegator, child)
}

#[test]
fn a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation() {
    let mut log = Log::new();
    let (mut delegator, mut child) = delegation(&mut log);
    // Whoever took the delegate's next key rotates to keys of their own, and the delegator, deceived, anchors it.
    let taken = child.rot_to(99, vec![]);
    delegator.anchor(&[&taken], &mut log);
    assert_eq!(log.process(child.sign(&taken)).unwrap(), Outcome::Accepted);
    let ixn = interact(&child.pre, 2, taken.said(), vec![]).unwrap();
    log.process(signed(ixn, &signer(21))).unwrap();

    // The delegate's own rotation at the same sequence number. Until the delegator anchors it, it waits.
    let own = child.rot(vec![]);
    assert!(log.process(child.sign(&own)).is_err());
    assert_eq!(
        log.receive(child.sign(&own), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    // Rule B1: the delegator anchors it in a later event, and it supersedes the other and what followed.
    delegator.anchor(&[&own], &mut log);
    assert!(log.escrowed().is_empty());
    let kel = log.kel(&child.pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), own.said());
    assert_eq!(kel.state().unwrap().sn, 1);
    assert_eq!(kel.superseded().unwrap().len(), 2);
    assert!(!kel.is_duplicitous());
    assert_eq!(kel.first_seen(own.said()).unwrap(), Some(3));
    // The superseded rotation does not come back.
    assert!(log.process(child.sign(&taken)).is_err());
    assert!(!log.kel(&child.pre).unwrap().is_duplicitous());
    child.step(&own);

    // Only the latest delegated rotation can be superseded. After another rotation follows, a
    // third version of the event at sequence number 1 is a fork, whatever the delegator anchors.
    let next = child.rot(vec![]);
    delegator.anchor(&[&next], &mut log);
    child.accept(&next, &mut log);
    let mut back = child.clone();
    (back.k, back.sn, back.prior) = (
        0,
        0,
        log.kel(&child.pre)
            .unwrap()
            .event_at(0)
            .unwrap()
            .unwrap()
            .said()
            .into(),
    );
    let third = back.rot_to(77, vec![]);
    delegator.anchor(&[&third], &mut log);
    assert_eq!(
        log.process(back.sign(&third)).unwrap(),
        Outcome::Duplicitous
    );
    assert_eq!(
        log.kel(&child.pre)
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        own.said()
    );
    reopens(&log);
}

#[test]
fn of_two_rotations_one_event_delegates_the_later_seal_holds() {
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let (a, b) = (child.rot_to(98, vec![]), child.rot_to(99, vec![]));
    // Rule B2: both seals are in one event of the delegator; the second in the list holds.
    delegator.anchor(&[&a, &b], &mut log);
    let mut first = log.clone();
    assert_eq!(first.process(child.sign(&a)).unwrap(), Outcome::Accepted);
    assert_eq!(
        first.process(child.sign(&b)).unwrap(),
        Outcome::Recovered(1)
    );
    assert!(!first.kel(&child.pre).unwrap().is_duplicitous());
    // In the other order the earlier seal does not supersede: rule C1 discards it from the log,
    // and the log keeps it as evidence that two versions were signed and delegated.
    assert_eq!(log.process(child.sign(&b)).unwrap(), Outcome::Accepted);
    assert_eq!(log.process(child.sign(&a)).unwrap(), Outcome::Duplicitous);
    let kel = log.kel(&child.pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), b.said());
    assert!(kel.is_duplicitous());

    // A rotation the delegator anchored earlier does not supersede one it anchored later.
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let (a, b) = (child.rot_to(98, vec![]), child.rot_to(99, vec![]));
    delegator.anchor(&[&a], &mut log);
    delegator.anchor(&[&b], &mut log);
    assert_eq!(log.process(child.sign(&b)).unwrap(), Outcome::Accepted);
    assert_eq!(log.process(child.sign(&a)).unwrap(), Outcome::Duplicitous);
    reopens(&log);
}

#[test]
fn recovery_reaches_down_from_the_log_where_a_rule_is_met() {
    // Rule B3: the delegator anchored the taken rotation in an interaction, then recovers its own
    // log with a rotation at that sequence number, which anchors the delegate's own rotation.
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let (taken, own) = (child.rot_to(99, vec![]), child.rot(vec![]));
    let before = delegator.clone();
    delegator.anchor(&[&taken], &mut log);
    log.process(child.sign(&taken)).unwrap();
    let recovery = before.rot(vec![a_seal(&own)]);
    assert_eq!(
        log.process(before.sign(&recovery)).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(
        log.process(child.sign(&own)).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(
        log.kel(&child.pre)
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        own.said()
    );

    // Rule C, through three logs: a root delegates a middle identifier, which delegates a leaf.
    // The middle identifier's rotation keys are taken, and with them a rotation of the leaf is
    // delegated. The root anchors the middle identifier's own rotation later (rule B1 there),
    // which anchors the leaf's own rotation: that one supersedes, because the event that
    // delegated the other is no longer in the middle log.
    let mut log = Log::new();
    let (mut root, mut middle) = delegation(&mut log);
    let (mut leaf, dip) = Party::start(40, Some(&middle.pre), &[]);
    middle.anchor(&[&dip], &mut log);
    leaf.accept(&dip, &mut log);
    let (leaf_taken, leaf_own) = (leaf.rot_to(99, vec![]), leaf.rot(vec![]));
    let middle_taken = middle.rot_to(98, vec![a_seal(&leaf_taken)]);
    let middle_own = middle.rot(vec![a_seal(&leaf_own)]);
    root.anchor(&[&middle_taken], &mut log);
    log.process(middle.sign(&middle_taken)).unwrap();
    log.process(leaf.sign(&leaf_taken)).unwrap();
    // The leaf's own rotation is anchored nowhere the logs hold yet.
    assert!(log.process(leaf.sign(&leaf_own)).is_err());
    root.anchor(&[&middle_own], &mut log);
    assert_eq!(
        log.process(middle.sign(&middle_own)).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(
        log.process(leaf.sign(&leaf_own)).unwrap(),
        Outcome::Recovered(1)
    );
    let kel = log.kel(&leaf.pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), leaf_own.said());
    assert!(!kel.is_duplicitous());
    // The taken rotation's delegation is gone with the event that held it: it is refused.
    assert!(log.process(leaf.sign(&leaf_taken)).is_err());

    // A rotation that is not delegated never supersedes another rotation (rule A1).
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let (a, b) = (party.rot_to(98, vec![]), party.rot(vec![]));
    log.process(party.sign(&a)).unwrap();
    assert_eq!(log.process(party.sign(&b)).unwrap(), Outcome::Duplicitous);
    reopens(&log);
}
