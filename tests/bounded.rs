//! A state read through its store answers as the same state held whole in memory does. Random
//! sequences of events, among them recoveries, forks, delegation, late receipts, registry
//! events and arrivals out of order, are given to both, the one read through its store with
//! room for one or two logs. Every public query must answer the same, then and when both are
//! opened again.
//!
//! And a stored record altered or removed under a state that runs is an error wherever it is
//! read: never a shorter log, a missing credential or a missing revocation.

use std::collections::BTreeMap;
use std::fmt::Debug;

use proptest::prelude::*;
use serde_json::Value;

use openkeri::endpoint::Endpoints;
use openkeri::event::{
    incept, interact, receipt, rotate, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Kel, Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::observer::Observer;
use openkeri::registry::{self, Blinded, Transaction};
use openkeri::routed::Heading;
use openkeri::said::Kind;
use openkeri::store::{Change, Memory, Persist, Shared, Store, Stored};
use openkeri::threshold::Threshold;
use openkeri::watch::Watcher;
use openkeri::witness::Witness;
use openkeri::{http, merkle, tel, witness, Result};

const DT: &str = "2021-01-01T00:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// The key of a witness of every identifier here, and of one that is no witness.
fn fixed(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], false)
}

const WITNESS: u8 = 250;
const OTHER: u8 = 251;

// ---- the parties ----

/// An event as its controller made it: its digest, and the place of its keys among them.
#[derive(Debug, Clone)]
struct Made {
    said: String,
    key: u8,
    raw: Vec<u8>,
}

/// A controller, and the log it holds of itself.
#[derive(Debug, Clone)]
struct Party {
    base: u8,
    pre: String,
    delegator: Option<usize>,
    log: Vec<Made>,
}

impl Party {
    fn key(&self, n: u8) -> Signer {
        signer(self.base + n)
    }

    fn next(&self) -> u128 {
        self.log.len() as u128
    }

    /// The event as its controller and its witness signed it.
    fn signed(&self, event: Event, key: u8) -> Message {
        let signature = self.key(key).sign_indexed(&event.raw, 0);
        let receipt = fixed(WITNESS).sign_indexed(&event.raw, 0);
        let mut message = Message::new(event, vec![signature]);
        message.witness_signatures.push(receipt);
        message
    }

    /// An interaction at `sn`, after the event the log holds before it.
    fn interaction(&self, sn: u128, seals: Vec<Value>) -> Message {
        let before = &self.log[sn as usize - 1];
        self.signed(
            interact(&self.pre, sn, &before.said, seals).unwrap(),
            before.key,
        )
    }

    /// A rotation at `sn`, after the event the log holds before it.
    fn rotation(&self, sn: u128, data: Vec<Value>) -> (Message, u8) {
        let before = &self.log[sn as usize - 1];
        let key = before.key + 1;
        let rot = rotate(&Rotation {
            pre: self.pre.clone(),
            sn,
            prior: before.said.clone(),
            keys: vec![self.key(key).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&self.key(key + 1).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 1,
            cuts: vec![],
            adds: vec![],
            data,
            delegated: self.delegator.is_some(),
            config: vec![],
        })
        .unwrap();
        (self.signed(rot, key), key)
    }

    /// Holds an event at `sn`, over what the log held from there.
    fn hold(&mut self, sn: u128, message: &Message, key: u8) {
        self.log.truncate(sn as usize);
        self.log.push(Made {
            said: message.event.said().into(),
            key,
            raw: message.event.raw.clone(),
        });
    }
}

/// What arrives at a validator.
#[derive(Debug, Clone)]
enum Item {
    Key(Message),
    Tel(Message),
    Spec(Transaction, Option<merkle::Proof>),
    Block(String, Blinded),
}

/// One step: what is done, by whom, a number it is done with, and whether what it makes arrives
/// late.
type Step = (u8, u8, u8, bool);

struct World {
    parties: Vec<Party>,
    count: usize,
    /// Registries of each kind, by issuer, with their last events.
    tels: Vec<(usize, String)>,
    issued: Vec<(usize, String, Option<Event>)>,
    specs: Vec<(usize, Transaction)>,
    /// Whether no recovery goes back over a registry event's anchor, and from where in each
    /// party's log one may.
    kept: Option<[u128; 3]>,
}

impl World {
    /// Two identifiers of their own, and one that the first delegates.
    fn new() -> (Self, Vec<Item>) {
        let mut parties: Vec<Party> = Vec::new();
        let mut items = Vec::new();
        for (base, delegator) in [(1u8, None), (81, None), (161, Some(0))] {
            let icp = incept(&Inception {
                delegator: delegator.map(|d: usize| parties[d].pre.clone()),
                witnesses: vec![fixed(WITNESS).public_key()],
                witness_threshold: 1,
                ..Inception::single(
                    &signer(base).public_key(),
                    &key_digest(&signer(base + 1).public_key()),
                )
            })
            .unwrap();
            let party = Party {
                base,
                pre: icp.pre().into(),
                delegator,
                log: vec![Made {
                    said: icp.said().into(),
                    key: 0,
                    raw: icp.raw.clone(),
                }],
            };
            let mut message = party.signed(icp, 0);
            if let Some(d) = delegator {
                let anchor = vec![seal(&party.pre, 0, message.event.said())];
                let ixn = parties[d].interaction(parties[d].next(), anchor);
                message.seal_source = Some((parties[d].next(), ixn.event.said().into()));
                let (sn, key) = (parties[d].next(), parties[d].log.last().unwrap().key);
                parties[d].hold(sn, &ixn, key);
                items.push(Item::Key(ixn));
            }
            items.push(Item::Key(message));
            parties.push(party);
        }
        let world = Self {
            parties,
            count: 0,
            tels: Vec::new(),
            issued: Vec::new(),
            specs: Vec::new(),
            kept: None,
        };
        (world, items)
    }

    /// Anchors seals in the log of `who`, at its end.
    fn anchor(&mut self, who: usize, seals: Vec<Value>) -> Item {
        let party = &mut self.parties[who];
        let (sn, key) = (party.next(), party.log.last().unwrap().key);
        let ixn = party.interaction(sn, seals);
        party.hold(sn, &ixn, key);
        let bears = |seal: &Value| seal.get("n").is_none();
        if let (Some(kept), true) = (&mut self.kept, ixn.event.anchors().iter().any(bears)) {
            kept[who] = sn + 1;
        }
        Item::Key(ixn)
    }

    /// A receipt of an event of `who`, by the holder of a fixed key.
    fn receipted(&self, who: usize, at: u128, by: u8) -> Item {
        let (party, by) = (&self.parties[who], fixed(by));
        let made = &party.log[at as usize];
        let mut message = Message::new(receipt(&party.pre, at, &made.said).unwrap(), vec![]);
        let signature = by.sign(&made.raw);
        message.receipts.push((by.public_key(), signature));
        Item::Key(message)
    }

    /// A place back in the log of `who`, never its inception.
    fn back(&self, who: usize, n: u8) -> Option<u128> {
        let next = self.parties[who].next();
        (next > 1).then(|| next - 1 - u128::from(n) % (next - 1).min(12))
    }

    fn step(&mut self, (act, who, n, _): Step) -> Vec<Item> {
        self.count += 1;
        let count = self.count;
        let who = usize::from(who) % self.parties.len();
        let mark = vec![serde_json::json!({ "n": count })];
        match act {
            // An interaction, or a run of them.
            0 | 1 => (0..=n % 5)
                .map(|_| self.anchor(who, mark.clone()))
                .collect(),
            // An interaction that comes before its witness's receipt.
            2 => {
                let mut ixn = self.anchor(who, mark);
                if let Item::Key(message) = &mut ixn {
                    message.witness_signatures.clear();
                }
                let at = self.parties[who].next() - 1;
                vec![ixn, self.receipted(who, at, WITNESS)]
            }
            // A rotation, at the end or over what the log held from an earlier place: over
            // interactions it recovers, over a rotation it is a fork unless it is delegated.
            3 | 4 => {
                let at = match act {
                    3 => self.parties[who].next(),
                    _ => match self.back(who, n) {
                        Some(at) => at,
                        None => return vec![],
                    },
                };
                let kept = self.kept.map_or(0, |from| from[who]);
                if at < kept || self.parties[who].log[at as usize - 1].key > 70 {
                    return vec![];
                }
                let (mut message, key) = self.parties[who].rotation(at, mark);
                let mut items = Vec::new();
                if let Some(d) = self.parties[who].delegator {
                    // One in four is not anchored, and waits.
                    if n % 4 != 3 {
                        let anchor = seal(&self.parties[who].pre, at, message.event.said());
                        items.push(self.anchor(d, vec![anchor]));
                        let sn = self.parties[d].next() - 1;
                        message.seal_source =
                            Some((sn, self.parties[d].log[sn as usize].said.clone()));
                    }
                }
                self.parties[who].hold(at, &message, key);
                items.push(Item::Key(message));
                items
            }
            // A second version of an event, which its controller does not hold.
            5 => match self.back(who, n) {
                Some(at) => vec![Item::Key(self.parties[who].interaction(at, mark))],
                None => vec![],
            },
            // A receipt of an earlier event, by its witness or by another.
            6 | 7 => {
                let at = u128::from(n) % self.parties[who].next();
                vec![self.receipted(who, at, if act == 6 { WITNESS } else { OTHER })]
            }
            // A registry of keripy's kind.
            8 => {
                let nonce = format!("A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8{count:05}");
                let vcp = tel::registry_incept(&self.parties[who].pre, &nonce).unwrap();
                self.tels.push((who, vcp.pre().into()));
                let ixn = self.anchor(who, vec![seal(vcp.pre(), 0, vcp.said())]);
                vec![ixn, Item::Tel(Message::new(vcp, vec![]))]
            }
            // An issuance in one, or the revocation of an earlier issuance.
            9 | 10 => {
                let event = if act == 9 {
                    let Some((who, registry)) = pick(&self.tels, n) else {
                        return vec![];
                    };
                    let id = format!("ECredential{count:033}");
                    let iss = tel::issue(&id, &registry, DT).unwrap();
                    self.issued.push((who, registry, Some(iss.clone())));
                    (who, iss)
                } else {
                    let Some((who, registry, Some(iss))) = pick(&self.issued, n) else {
                        return vec![];
                    };
                    let rev = tel::revoke(iss.pre(), &registry, iss.said(), DT).unwrap();
                    (who, rev)
                };
                let (who, event) = event;
                let sn = event.sn().unwrap();
                let ixn = self.anchor(who, vec![seal(event.pre(), sn, event.said())]);
                vec![ixn, Item::Tel(Message::new(event, vec![]))]
            }
            // A registry of the specification.
            11 => {
                let nonce = format!("0ABhY2Rjc3BlY3dvcm{count:06}");
                let format = Format::v2(Kind::Json);
                let rip = registry::incept(&self.parties[who].pre, &nonce, DT, format).unwrap();
                self.specs.push((who, rip.clone()));
                let ixn = self.anchor(who, vec![rip.anchor().unwrap()]);
                vec![ixn, Item::Spec(rip, None)]
            }
            // An event in one: in the open, blinded and then disclosed, or under a Merkle root.
            12 | 13 => {
                if self.specs.is_empty() {
                    return vec![];
                }
                let place = usize::from(n) % self.specs.len();
                let (who, last) = self.specs[place].clone();
                let (rd, format) = (last.registry().to_string(), Format::v2(Kind::Json));
                let td = format!("ECredential{:033}", count % 3);
                let state = if n % 2 == 0 { "issued" } else { "revoked" };
                let (sn, prior) = (last.sn() + 1, last.said());
                let (event, block) = if n % 3 == 0 {
                    let block =
                        Blinded::new(&format!("0ABhY2Rjc3BlY3dvcm{count:06}"), &td, state).unwrap();
                    let bup = registry::blind_update(&rd, sn, prior, DT, &block.d, format).unwrap();
                    (bup, (n % 9 != 0).then_some(block))
                } else {
                    let upd = registry::update(&rd, sn, prior, DT, &td, state, format).unwrap();
                    (upd, None)
                };
                self.specs[place].1 = event.clone();
                let mut items = if act == 12 {
                    vec![
                        self.anchor(who, vec![event.anchor().unwrap()]),
                        Item::Spec(event, None),
                    ]
                } else {
                    let leaves = [event.said().to_string(), format!("E{count:043}")];
                    let root = merkle::root("E", &leaves).unwrap();
                    let proof = merkle::proof("E", &leaves, 0).unwrap();
                    vec![
                        self.anchor(who, vec![merkle::seal(&root).unwrap().to_json()]),
                        Item::Spec(event, Some(proof)),
                    ]
                };
                items.extend(block.map(|block| Item::Block(rd, block)));
                items
            }
            _ => vec![],
        }
    }
}

fn pick<T: Clone>(from: &[T], n: u8) -> Option<T> {
    from.get(usize::from(n) % from.len().max(1)).cloned()
}

// ---- every answer a state gives ----

/// Every answer of a state, each under what was asked.
#[derive(Default)]
struct Answers(BTreeMap<String, Result<String>>);

impl Answers {
    /// Notes an answer, and gives it on where there is one.
    fn say<T: Debug>(&mut self, asked: String, answer: Result<T>) -> Option<T> {
        let text = answer.as_ref().map(|a| format!("{a:?}"));
        self.0.insert(asked, text.map_err(Clone::clone));
        answer.ok()
    }

    fn list<T: Debug>(
        &mut self,
        asked: String,
        answers: impl Iterator<Item = Result<T>>,
    ) -> Vec<T> {
        self.say(asked, answers.collect::<Result<Vec<T>>>())
            .unwrap_or_default()
    }
}

/// Every answer of a log about one identifier.
fn kel_answers(pre: &str, kel: &Kel, out: &mut Answers) {
    let ask = |what: &str| format!("{pre} {what}");
    out.say(ask("state"), Ok(kel.state()));
    out.say(ask("superseded count"), Ok(kel.superseded_count()));
    out.say(ask("duplicitous"), Ok(kel.is_duplicitous()));
    out.say(ask("last establishment"), kel.last_establishment());
    out.list(ask("messages"), kel.messages());
    let seals = out.list(ask("seals"), kel.seals());
    let forks = out.say(ask("forks"), kel.forks());
    let superseded = out.say(ask("superseded"), kel.superseded());
    let replayed = out.list(ask("replay"), kel.replay());
    let length = kel.state().map_or(0, |s| s.sn + 1);
    for sn in 0..length + 2 {
        out.say(ask(&format!("state at {sn}")), kel.state_at(sn));
        out.say(ask(&format!("event at {sn}")), kel.event_at(sn));
        out.say(ask(&format!("message at {sn}")), kel.message_at(sn));
        out.say(ask(&format!("endorsed at {sn}")), kel.endorsements_at(sn));
    }
    for from in [0, 1, length / 2, length] {
        out.list(
            ask(&format!("replay from {from}")),
            kel.replay_messages(from),
        );
    }
    for (_, seal) in &seals {
        out.say(ask(&format!("seal {seal:?}")), kel.find_seal(seal));
    }
    let events: Vec<&Message> = replayed
        .iter()
        .map(|(_, m)| &**m)
        .chain(superseded.iter().flat_map(|m| m.iter()))
        .chain(forks.iter().flat_map(|m| m.iter()))
        .collect();
    for event in events.iter().map(|m| &m.event) {
        out.say(
            ask(&format!("first seen {}", event.said())),
            kel.first_seen(event.said()),
        );
        for anchor in event.anchors() {
            out.say(
                ask(&format!("anchoring {anchor}")),
                kel.first_anchoring(anchor),
            );
            if let (Some(i), Some(d)) = (anchor["i"].as_str(), anchor["d"].as_str()) {
                out.say(ask(&format!("anchor {i} 0 {d}")), kel.anchor_of(i, 0, d));
                out.say(ask(&format!("anchor {i} 1 {d}")), kel.anchor_of(i, 1, d));
            }
        }
    }
}

fn log_answers(log: &Log, out: &mut Answers) {
    out.say("escrowed".into(), Ok(log.escrowed()));
    out.say("wanted".into(), log.wanted());
    for pre in log.identifiers() {
        let Some(kel) = out.say(format!("{pre} read"), log.read(pre).map(Quiet)) else {
            continue;
        };
        let kel = kel.0.unwrap();
        kel_answers(pre, &kel, out);
        for (_, seal) in kel.seals().map_while(Result::ok) {
            out.say(format!("resolve {seal:?}"), log.resolve(&seal));
        }
        for sn in 0..=kel.state().unwrap().sn {
            out.say(
                format!("{pre} receipts {sn}"),
                witness::receipts(log, pre, sn),
            );
            out.say(format!("{pre} tally {sn}"), witness::tally(log, pre, sn));
        }
    }
}

/// An answer whose own form says how it is held, which differs between the two.
struct Quiet<T>(T);

impl<T> Debug for Quiet<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("held")
    }
}

fn observer_answers(o: &Observer) -> Answers {
    let mut answers = Answers::default();
    let out = &mut answers;
    log_answers(&o.log, out);
    let waiting: Vec<_> = o.tel.escrowed().collect();
    out.say("tel escrowed".into(), Ok(waiting));
    for id in out.list("tel".into(), o.tel.identifiers()) {
        if let Some(held) = out.say(format!("{id} read"), o.tel.registry(&id).map(Quiet)) {
            let held = held.0.unwrap();
            let terms = (held.issuer.clone(), held.backers(), held.threshold());
            out.say(format!("{id} terms"), Ok(terms));
            out.say(format!("{id} management"), held.management());
            for n in 0..70 {
                let td = format!("ECredential{n:033}");
                out.say(format!("{id} {td} history"), held.history(&td));
                out.say(format!("{id} {td} signatures"), held.signatures(&td));
            }
        }
        out.say(format!("{id} replay"), o.replay(&id, None));
        let mut after = None;
        for part in 0.. {
            let page = o.tel.replay_page(&id, after.as_deref(), 2, &o.log);
            let page = out.say(format!("{id} part {part}"), page);
            let last = page.flatten().and_then(|p| p.last().cloned());
            match last.map(|m| m.event.pre().to_string()) {
                Some(credential) if credential != id => after = Some(credential),
                _ => break,
            }
        }
        for n in 0..70 {
            let td = format!("ECredential{n:033}");
            let status = out.say(format!("{id} {td} status"), o.tel.status(&id, &td));
            out.say(format!("{id} {td} digest"), o.tel.digest_of(&id, &td));
            if status.is_some_and(|s| s != tel::Status::NotIssued) {
                out.say(format!("{id} {td} replay"), o.replay(&id, Some(&td)));
            }
        }
    }
    for rd in out.list("registries".into(), o.registries.identifiers()) {
        out.say(format!("{rd} stream"), o.stream(&rd));
        out.say(format!("{rd} proofs"), o.proofs(&rd));
        out.say(
            format!("{rd} replay"),
            o.registries.replay(&rd, None, &o.log),
        );
        for n in 0..3 {
            let td = format!("ECredential{n:033}");
            out.say(format!("{rd} {td} state"), o.registries.state(&rd, &td));
        }
        let read = o.registries.registry(&rd).map(Quiet);
        let Some(held) = out.say(format!("{rd} read"), read) else {
            continue;
        };
        let held = held.0.unwrap();
        out.say(
            format!("{rd} inception"),
            Ok((&held.issuer, held.inception())),
        );
        for event in out.list(format!("{rd} events"), held.events()) {
            let sn = event.sn();
            out.say(format!("{rd} proof {sn}"), held.proof(sn));
            if let Some(b) = event.sad.get("b").and_then(Value::as_str) {
                out.say(format!("{rd} disclosed {b}"), held.disclosed(b));
            }
        }
    }
    answers
}

fn watcher_answers(w: &Watcher) -> Answers {
    let mut out = Answers::default();
    log_answers(&w.log, &mut out);
    for pre in w.log.identifiers() {
        out.say(format!("{pre} evidence"), w.juror.evidence(pre));
        out.say(format!("{pre} notice"), w.state(pre, DT));
    }
    out
}

/// Both answer the same, and each with an answer.
#[track_caller]
fn same(what: &str, whole: &Answers, through: &Answers) {
    for (asked, answer) in &whole.0 {
        let whole = answer.as_ref().unwrap();
        match through.0.get(asked) {
            Some(Ok(through)) => assert_eq!(whole, through, "{what}: {asked}"),
            other => panic!("{what}: {asked}: {whole} is {other:?}"),
        }
    }
    assert_eq!(whole.0.len(), through.0.len(), "{what}");
}

/// Each answer is the one given before the store was changed, or an error; and where one is
/// missing, another is an error. Gives how many are.
#[track_caller]
fn true_or_error(what: &str, before: &Answers, after: &Answers) -> usize {
    for (asked, answer) in &after.0 {
        if let Ok(answer) = answer {
            let was = before.0.get(asked).and_then(|a| a.as_ref().ok());
            assert_eq!(Some(answer), was, "{what}: {asked}");
        }
    }
    let errors = after.0.values().filter(|a| a.is_err()).count();
    assert!(errors > 0 || after.0.len() == before.0.len(), "{what}");
    errors
}

// ---- the two states side by side ----

type Disk = Shared<Memory>;

/// One state held whole and one read through its store.
struct Pair<T: Persist> {
    whole: Stored<T, Disk>,
    through: Stored<T, Disk>,
    disks: [Disk; 2],
    open: fn(&Disk) -> Result<T>,
    open_through: fn(&Disk) -> Result<T>,
}

impl<T: Persist> Pair<T> {
    fn new(open: fn(&Disk) -> Result<T>, open_through: fn(&Disk) -> Result<T>) -> Self {
        let disks = [Disk::default(), Disk::default()];
        Self {
            whole: Stored::open(disks[0].clone(), open).unwrap(),
            through: Stored::open(disks[1].clone(), open_through).unwrap(),
            disks,
            open,
            open_through,
        }
    }

    /// Does the same to both, which must answer the same.
    fn both<A: Debug>(&mut self, act: impl Fn(&mut T) -> A) {
        let whole = self.whole.update(&act).unwrap();
        let through = self.through.update(&act).unwrap();
        assert_eq!(format!("{whole:?}"), format!("{through:?}"));
    }

    fn compare(&mut self, answers: fn(&T) -> Answers) {
        let whole = answers(self.whole.held_mut());
        same("as they are", &whole, &answers(self.through.held_mut()));
    }

    /// Opens both again, and each of them from the store of the other.
    fn reopen(&mut self, answers: fn(&T) -> Answers) {
        let [a, b] = &self.disks;
        let whole = match (self.open)(a) {
            Ok(whole) => answers(&whole),
            // A store that is refused is refused whichever way it is opened. A registry whose
            // anchor a recovery superseded after it was taken in is.
            Err(e) => {
                assert!((self.open)(b).is_err(), "{e}");
                assert!((self.open_through)(b).is_err(), "{e}");
                assert!((self.open_through)(&Shared::new(copy(a))).is_err());
                return;
            }
        };
        same(
            "whole, from the other store",
            &whole,
            &answers(&(self.open)(b).unwrap()),
        );
        let other = Shared::new(copy(a));
        let crossed = (self.open_through)(&other).unwrap();
        same("read through the other store", &whole, &answers(&crossed));
        self.whole = Stored::open(a.clone(), |s| (self.open)(s)).unwrap();
        self.through = Stored::open(b.clone(), |s| (self.open_through)(s)).unwrap();
        self.compare(answers);
    }
}

/// The tables a state here writes what it took in to.
const TAKEN: [&str; 15] = [
    "kel.event",
    "kel.fork",
    "kel.escrow",
    "kel.own",
    "kel.ledger",
    "tel.event",
    "tel.escrow",
    "registry.event",
    "registry.block",
    "bada.record",
    "mailbox.message",
    "mailbox.arrived",
    "mailbox.first",
    "mailbox.waiting",
    "juror.evidence",
];

/// The tables made from those, by a state read through its store, whenever one is opened.
const MADE: [&str; 11] = [
    "kel.state",
    "kel.index",
    "kel.tree",
    "tel.index",
    "tel.tree",
    "registry.index",
    "registry.tree",
    "bada.tree",
    "mailbox.shelf",
    "mailbox.tree",
    "juror.tree",
];

/// What a store holds of what was taken in, as one written before the other tables were.
fn copy(disk: &Disk) -> Memory {
    let mut out = Memory::new();
    for table in TAKEN {
        for (key, value) in disk.range(table, &[]).unwrap() {
            out.apply(&[Change::put(table, key, value)]).unwrap();
        }
    }
    out
}

fn give(o: &mut Observer, item: &Item) -> String {
    let given = match item.clone() {
        Item::Key(message) => format!("{:?}", o.log.receive(message, Source::Remote)),
        Item::Tel(message) => format!("{:?}", o.take(message)),
        Item::Spec(event, None) => format!("{:?}", o.registries.process(event, &o.log)),
        Item::Spec(event, Some(proof)) => {
            format!("{:?}", o.registries.process_in_tree(event, &proof, &o.log))
        }
        Item::Block(rd, block) => format!("{:?}", o.registries.disclose(&rd, block)),
    };
    o.retry();
    given
}

fn observers(limit: usize) -> Pair<Observer> {
    match limit {
        1 => Pair::new(|s| Observer::open(s), |s| Observer::open_through(s, 1)),
        _ => Pair::new(|s| Observer::open(s), |s| Observer::open_through(s, 2)),
    }
}

/// The items of `steps` in the order they arrive, the late ones after some of the others. Where
/// `keep` is set, no recovery supersedes a registry event's anchor.
fn arrivals(steps: &[Step], keep: bool) -> Vec<Item> {
    let (mut world, mut items) = World::new();
    world.kept = keep.then_some([0; 3]);
    let mut late = Vec::new();
    for step in steps {
        let made = world.step(*step);
        if step.3 {
            late.extend(made);
        } else {
            items.extend(made);
            if step.2 % 3 == 0 && !late.is_empty() {
                items.push(late.remove(usize::from(step.2) % late.len()));
            }
        }
    }
    items.extend(late.into_iter().rev());
    items
}

fn steps(most: usize) -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec((0u8..14, any::<u8>(), any::<u8>(), any::<bool>()), 1..most)
}

/// Slow in a debug build: few cases there, unless `PROPTEST_CASES` says otherwise.
fn cases() -> ProptestConfig {
    let set = std::env::var_os("PROPTEST_CASES").is_some();
    let default = ProptestConfig::default();
    ProptestConfig {
        cases: if set { default.cases } else { 12 },
        ..default
    }
}

proptest! {
    #![proptest_config(cases())]

    #[test]
    fn an_observer_read_through_its_store_answers_as_one_held_whole(
        steps in steps(40), limit in 1usize..3,
    ) {
        let mut pair = observers(limit);
        let items = arrivals(&steps, false);
        for (n, item) in items.iter().enumerate() {
            pair.both(|o| give(o, item));
            if n == items.len() / 2 {
                pair.reopen(observer_answers);
            }
        }
        pair.compare(observer_answers);
        pair.reopen(observer_answers);
    }

    #[test]
    fn a_watcher_read_through_its_store_answers_as_one_held_whole(steps in steps(40)) {
        let mut pair = Pair::new(
            |s| Watcher::open(Some(fixed(OTHER)), s),
            |s| Watcher::open_through(Some(fixed(OTHER)), s, 1),
        );
        let items = arrivals(&steps, false);
        for (n, item) in items.iter().enumerate() {
            if let Item::Key(message) = item {
                pair.both(|w| w.see(message.clone()));
            }
            if n == items.len() / 2 {
                pair.reopen(watcher_answers);
            }
        }
        pair.compare(watcher_answers);
        pair.reopen(watcher_answers);
    }

    /// The same for a mailbox: messages put, read, and removed by age and by size.
    #[test]
    fn a_mailbox_read_through_its_store_answers_as_one_held_whole(
        acts in proptest::collection::vec((0u8..8, 0u8..3, 0u8..3, 0u8..60), 1..60),
    ) {
        let mut pair = Pair::new(|s| Mailbox::open(s), Mailbox::open_through);
        for (n, (act, who, topic, minute)) in acts.iter().enumerate() {
            let pre = format!("ERecipient{who}");
            let topic = format!("/topic{topic}");
            let now = format!("2021-01-01T00:{minute:02}:00.000000+00:00");
            let before = format!("2021-01-01T00:{:02}:00.000000+00:00", minute / 2);
            match act {
                0..=5 => pair.both(|m| {
                    m.put_at(&pre, &topic, format!("message {n}").as_bytes(), &now)
                }),
                6 => pair.both(|m| m.trim(&now, Some(&before), None)),
                _ => pair.both(|m| m.trim(&now, None, Some(usize::from(*minute)))),
            }
            pair.compare(mailbox_answers);
        }
        pair.reopen(mailbox_answers);
    }

    /// And for signed replies: the latest of each name, whichever came first.
    #[test]
    fn records_read_through_their_store_answer_as_those_held_whole(
        acts in proptest::collection::vec((0u8..3, 0u8..4, 0u8..3, 0u8..60, any::<bool>()), 1..40),
    ) {
        let mut pair = Pair::new(
            |s| Endpoints::open(s, &Log::new()),
            |s| Endpoints::open_through(s, &Log::new()),
        );
        for (who, name, kind, minute, allow) in acts {
            let key = fixed(200 + who);
            let pre = key.public_key();
            let dt = format!("2021-01-01T00:{minute:02}:00.000000+00:00");
            let heading = Heading { sender: &pre, dt: &dt, route: "" };
            let format = Format::V1;
            let other = fixed(200 + name).public_key();
            let reply = match kind {
                0 => Endpoints::role_reply(heading, &pre, "witness", &other, allow, format),
                1 => Endpoints::role_reply(heading, &pre, "watcher", &other, allow, format),
                _ => {
                    let url = format!("http://127.0.0.1:{minute}/");
                    let scheme = ["http", "tcp"][usize::from(allow)];
                    Endpoints::location_reply(heading, &pre, scheme, &url, format)
                }
            }
            .unwrap();
            let mut message = Message::new(reply, vec![]);
            message.receipts.push((pre, key.sign(&message.event.raw)));
            pair.both(|e| e.process(&message, &Log::new()));
        }
        pair.compare(endpoint_answers);
        pair.reopen(endpoint_answers);
    }
}

fn mailbox_answers(m: &Mailbox) -> Answers {
    let mut out = Answers::default();
    for who in 0..3 {
        let pre = format!("ERecipient{who}");
        out.say(format!("{pre} size"), m.size(&pre));
        let mut topics = BTreeMap::new();
        for topic in 0..3 {
            let topic = format!("/topic{topic}");
            topics.insert(topic.clone(), 1);
            for from in [0, 1, 5, 50] {
                out.say(format!("{pre} {topic} {from}"), m.from(&pre, &topic, from));
            }
            out.say(format!("{pre} {topic} count"), m.count(&pre, &topic));
            out.say(format!("{pre} {topic} next"), m.next(&pre, &topic));
        }
        let events = m.events(&pre, &mut topics);
        out.say(format!("{pre} events"), events.map(|e| (e, topics)));
    }
    out
}

fn endpoint_answers(e: &Endpoints) -> Answers {
    let mut out = Answers::default();
    let log = Log::new();
    let mut held = out.list("all".into(), e.records().all());
    held.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    for (by, name, _) in &held {
        out.say(format!("{by} {name}"), e.records().record(by, name));
        out.say(format!("{by} {name} value"), e.records().value(by, name));
    }
    for who in 200..204 {
        let pre = fixed(who).public_key();
        out.list(format!("{pre} under"), e.records().under(&pre, "/"));
        out.say(format!("{pre} roles"), e.roles(&pre, &log));
        out.say(format!("{pre} locations"), e.locations(&pre));
        out.say(format!("{pre} location proofs"), e.location_proofs(&pre));
        for role in ["witness", "watcher"] {
            out.say(format!("{pre} {role}"), e.authorized(&pre, role, &log));
            out.say(format!("{pre} {role} at"), e.endpoints(&pre, role, &log));
            out.say(format!("{pre} {role} proofs"), e.proofs(&pre, role, &log));
        }
        let by = [pre.clone()];
        out.say(format!("{pre} watched"), e.watched(&pre, &by));
        out.say(format!("{pre} followed"), e.followed(&by));
        out.say(format!("{pre} admissions"), e.admissions(&pre, &by));
    }
    out
}

// ---- damage ----

/// Changes each record of a store under a state that runs, one at a time, in every way and in
/// every table. `answers` asks a copy of the state where it can: a copy starts with nothing in
/// memory that a call before read back. Each answer must then be the one given before, or an error. Gives, for each
/// table, how many changes were made and how many of them made an answer an error.
fn damaged<T>(
    disk: &mut Disk,
    open: impl Fn(&Disk) -> T,
    answers: impl Fn(&T) -> Answers,
) -> BTreeMap<&'static str, (usize, usize)> {
    let state = open(disk);
    let before = answers(&state);
    let mut found = BTreeMap::new();
    for table in TAKEN.into_iter().chain(MADE) {
        let records = disk.range(table, &[]).unwrap();
        let tally: &mut (usize, usize) = found.entry(table).or_default();
        // Slow in a debug build: every fifth record there.
        let step = if cfg!(debug_assertions) { 5 } else { 1 };
        for (n, (key, value)) in records.iter().enumerate().step_by(step) {
            // The last byte changed, the record of another key, or none.
            let mut other = value.clone();
            match other.last_mut() {
                Some(last) => *last ^= 1,
                None => other.push(1),
            }
            let next = records[(n + 1) % records.len()].1.clone();
            let ways = [Some(other), Some(next).filter(|next| next != value), None];
            for (way, change) in ways.into_iter().enumerate() {
                let change = match (way, change) {
                    (2, _) => Change::delete(table, key.clone()),
                    (_, Some(value)) => Change::put(table, key.clone(), value),
                    (_, None) => continue,
                };
                disk.apply(&[change]).unwrap();
                let what = format!("{table} {n} changed in way {way}");
                let errors = true_or_error(&what, &before, &answers(&state));
                tally.0 += 1;
                tally.1 += usize::from(errors > 0);
                disk.apply(&[Change::put(table, key.clone(), value.clone())])
                    .unwrap();
            }
        }
    }
    same("put back", &before, &answers(&state));
    found
}

/// That each of these tables has records, and that every change to one of what was taken in,
/// and nearly every change to one of an index, made an answer an error. An index has records
/// that no question asked here reads.
fn check(found: &BTreeMap<&'static str, (usize, usize)>, tables: &[&'static str]) {
    for table in tables {
        let (changed, noticed) = found[table];
        assert!(changed > 0, "{table} holds nothing");
        let enough = match TAKEN.contains(table) {
            true => changed,
            false => changed * 8 / 10,
        };
        assert!(noticed >= enough, "{table}: {noticed} of {changed}");
    }
}

/// A run of interactions and a recovery over some of them, then every act, by each party.
fn busy() -> Vec<Item> {
    let mut steps: Vec<Step> = vec![(0, 1, 4, false), (4, 1, 2, false)];
    steps.extend((0..42u8).map(|n| (n % 14, n / 3, n.wrapping_mul(7) % 11, false)));
    arrivals(&steps, true)
}

/// The sequences here reach what they are for.
#[test]
fn the_events_here_are_taken_in_every_way_there_is() {
    let mut o = Observer::new();
    let mut given: BTreeMap<String, usize> = BTreeMap::new();
    for item in busy() {
        let kind = match item {
            Item::Key(_) => "key",
            Item::Tel(_) => "tel",
            Item::Spec(..) => "spec",
            Item::Block(..) => "block",
        };
        *given
            .entry(format!("{kind} {}", give(&mut o, &item)))
            .or_default() += 1;
    }
    println!("{given:#?}");
    for way in [
        "key Ok(Accepted)",
        "key Ok(Recovered(",
        "key Ok(Duplicitous)",
        "key Ok(Receipted(1))",
        "key Ok(Escrowed(",
        "tel Ok(Accepted)",
        "spec Ok(())",
        "block Ok(())",
    ] {
        assert!(
            given.keys().any(|k| k.starts_with(way)),
            "{way}: {given:#?}"
        );
    }
}

#[test]
fn a_changed_record_of_a_log_or_a_registry_is_an_error_and_never_another_answer() {
    let mut disk = Disk::default();
    let mut held = Stored::open(disk.clone(), |s| Observer::open_through(s, 1)).unwrap();
    for item in busy() {
        held.update(|o| give(o, &item)).unwrap();
    }
    drop(held);
    let open = |s: &Disk| Observer::open_through(s, 1).unwrap();
    let found = damaged(&mut disk, open, |o| observer_answers(&o.clone()));
    println!("{found:?}");
    check(
        &found,
        &[
            "kel.event",
            "kel.fork",
            "kel.index",
            "tel.event",
            "tel.index",
            "registry.event",
            "registry.block",
            "registry.index",
        ],
    );
}

#[test]
fn a_changed_record_of_a_watcher_a_mailbox_or_the_replies_is_an_error() {
    let mut disk = Disk::default();
    let key = || Some(fixed(OTHER));
    let open = |s: &Disk| Watcher::open_through(key(), s, 1);
    let mut held = Stored::open(disk.clone(), open).unwrap();
    for item in busy().into_iter().take(40) {
        if let Item::Key(message) = item {
            let _ = held.update(|w| w.see(message)).unwrap();
        }
    }
    drop(held);
    let found = damaged(
        &mut disk,
        |s| open(s).unwrap(),
        |w| {
            let mut copy = Watcher::new();
            (copy.log, copy.juror) = (w.log.clone(), w.juror.clone());
            watcher_answers(&copy)
        },
    );
    println!("{found:?}");
    check(&found, &["kel.event", "juror.evidence"]);

    let mut disk = Disk::default();
    let mut held = Stored::open(disk.clone(), Mailbox::open_through).unwrap();
    for n in 0..30 {
        let (pre, topic) = (format!("ERecipient{}", n % 3), format!("/topic{}", n % 2));
        held.update(|m| m.put_at(&pre, &topic, format!("message {n}").as_bytes(), DT))
            .unwrap()
            .unwrap();
    }
    drop(held);
    let open = |s: &Disk| Mailbox::open_through(s).unwrap();
    let found = damaged(&mut disk, open, |m| mailbox_answers(&m.clone()));
    println!("{found:?}");
    check(&found, &["mailbox.message", "mailbox.shelf"]);

    let mut disk = Disk::default();
    let mut held = Stored::open(disk.clone(), |s| Endpoints::open_through(s, &Log::new())).unwrap();
    for n in 0..12u8 {
        let key = fixed(200 + n % 4);
        let pre = key.public_key();
        let heading = Heading {
            sender: &pre,
            dt: DT,
            route: "",
        };
        let other = fixed(200 + n / 4).public_key();
        let reply = Endpoints::role_reply(heading, &pre, "witness", &other, true, Format::V1);
        let mut message = Message::new(reply.unwrap(), vec![]);
        message.receipts.push((pre, key.sign(&message.event.raw)));
        held.update(|e| e.process(&message, &Log::new()))
            .unwrap()
            .unwrap();
    }
    drop(held);
    let open = |s: &Disk| Endpoints::open_through(s, &Log::new()).unwrap();
    let found = damaged(&mut disk, open, endpoint_answers);
    println!("{found:?}");
    check(&found, &["bada.record"]);
}

/// An interaction and the witness receipt that arrived before it hold together: the event
/// gathers the waiting receipt and is accepted at once. What it made is written, so it survives
/// a reopen and the next event leaves no gap in the store.
#[test]
fn an_event_and_the_receipt_that_waited_for_it_are_written_across_a_reopen() {
    let (mut world, items) = World::new();
    let mut pair = observers(1);
    let mut late = world.step((2, 1, 0, false));
    late.reverse();
    for item in items.iter().chain(&late) {
        pair.both(|o| give(o, item));
    }
    let pre = world.parties[1].pre.clone();
    let sn = |o: &Observer| o.log.read(&pre).unwrap().unwrap().state().unwrap().sn;
    assert_eq!(sn(pair.whole.held_mut()), 1);
    pair.reopen(observer_answers);
    assert_eq!(sn(pair.whole.held_mut()), 1);
    let next = world.anchor(1, vec![]);
    pair.both(|o| give(o, &next));
    pair.reopen(observer_answers);
    assert_eq!(sn(pair.whole.held_mut()), 2);
}

/// A witness gives a receipt for each event, and every receipt it gave, from its store.
#[test]
fn a_witness_read_through_its_store_gives_the_receipts_it_gave() {
    let mut pair = Pair::new(
        |s| Witness::open(fixed(WITNESS), s),
        |s| Witness::open_through(fixed(WITNESS), s, 1),
    );
    let answers = |w: &Witness| {
        let mut out = Answers::default();
        log_answers(&w.log, &mut out);
        for pre in w.log.identifiers() {
            for sn in 0..40 {
                out.say(format!("{pre} given {sn}"), w.receipts(pre, sn));
            }
        }
        out
    };
    for item in busy() {
        if let Item::Key(message) = item {
            pair.both(|w| w.witness(message.clone(), Source::Remote).map(|_| ()));
            pair.both(|w| w.gossip(3).map(|visits| visits.len()));
        }
    }
    pair.compare(answers);
    pair.reopen(answers);
}

// ---- what a request reads ----

/// A store that counts the records it gave.
#[derive(Clone, Default)]
struct Counted(
    Shared<Memory>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
);

impl Counted {
    fn count(&self, records: usize) {
        self.1
            .fetch_add(records, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Store for Counted {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.count(1);
        self.0.get(table, key)
    }
    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let found = self.0.range(table, prefix)?;
        self.count(found.len());
        Ok(found)
    }
    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let found = self.0.page(table, from, limit)?;
        self.count(found.len());
        Ok(found)
    }
    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        self.0.apply(changes)
    }
}

/// What each request about a log of `events` events reads of the store: its last three events
/// by the number they were first seen at, the same by sequence number, the state of an event
/// long past, and a search for a seal that no event anchors.
fn reads(events: u64) -> [usize; 4] {
    let store = Counted::default();
    let open = |s: &Counted| Witness::open_through(fixed(WITNESS), s, 1);
    let mut w = Stored::open(store.clone(), open).unwrap();
    let key = signer(1);
    let icp = incept(&Inception {
        witnesses: vec![fixed(WITNESS).public_key()],
        witness_threshold: 1,
        ..Inception::single(&key.public_key(), &key_digest(&key.public_key()))
    })
    .unwrap();
    let pre = icp.pre().to_string();
    let mut last = icp;
    for sn in 1..=events {
        let next = interact(&pre, sn.into(), last.said(), vec![]).unwrap();
        let signed = |e: Event| {
            let signature = key.sign_indexed(&e.raw, 0);
            Message::new(e, vec![signature])
        };
        w.update(|w| w.witness(signed(last), Source::Local))
            .unwrap()
            .unwrap();
        last = next;
    }
    drop(w);
    let mut w = Stored::open(store.clone(), open).unwrap();
    let cost = |ask: &mut dyn FnMut()| {
        store.1.store(0, std::sync::atomic::Ordering::Relaxed);
        ask();
        store.1.load(std::sync::atomic::Ordering::Relaxed)
    };
    let mut asked = |request: http::Request| {
        let answer = w
            .update(|w| http::witness(w, &mut Endpoints::new(), &mut Mailbox::new(), &request, DT))
            .unwrap();
        assert_eq!(http::messages(&answer).unwrap().len(), 3);
    };
    let from = u128::from(events) - 3;
    let seen = cost(&mut || asked(http::log_query_seen(&pre, from)));
    let numbered = cost(&mut || asked(http::log_query(&pre, Some(from))));
    let kel = w.log.read(&pre).unwrap().unwrap();
    let state = cost(&mut || assert!(kel.state_at(from / 2).unwrap().is_some()));
    let seal = cost(&mut || assert!(kel.anchor_of(&pre, 0, "ENothing").unwrap().is_none()));
    [seen, numbered, state, seal]
}

#[test]
fn a_request_for_the_end_of_a_long_log_reads_no_more_than_for_a_short_one() {
    let (short, long) = (reads(40), reads(800));
    println!("records read, of 40 events {short:?}, of 800 {long:?}");
    for (what, reads) in ["seen", "numbered", "state", "seal"].iter().zip(long) {
        assert!(reads <= 60, "{what} reads {reads} records of 800 events");
    }
}

/// What requests about one credential of a registry of `credentials` read of the store: the
/// events of one it holds, of one it does not, and of a part of the registry.
fn registry_reads(credentials: usize) -> [usize; 3] {
    let store = Counted::default();
    let open = |s: &Counted| Observer::open_through(s, 2);
    let mut o = Stored::open(store.clone(), open).unwrap();
    let key = signer(1);
    let icp = incept(&Inception::single(
        &key.public_key(),
        &key_digest(&key.public_key()),
    ))
    .unwrap();
    let pre = icp.pre().to_string();
    let vcp = tel::registry_incept(&pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let named = |n: usize| format!("ECredential{n:033}");
    let issued = (0..credentials).map(|n| tel::issue(&named(n), &registry, DT).unwrap());
    let signed = |e: Event| {
        let signature = key.sign_indexed(&e.raw, 0);
        Message::new(e, vec![signature])
    };
    let mut last = icp.said().to_string();
    o.update(|o| o.log.receive(signed(icp), Source::Remote))
        .unwrap()
        .unwrap();
    for (n, event) in std::iter::once(vcp).chain(issued).enumerate() {
        let anchor = seal(event.pre(), event.sn().unwrap(), event.said());
        let ixn = interact(&pre, n as u128 + 1, &last, vec![anchor]).unwrap();
        last = ixn.said().to_string();
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((n as u128 + 1, last.clone()));
        o.update(|o| {
            o.log.receive(signed(ixn), Source::Remote).unwrap();
            assert_eq!(o.take(message).unwrap(), tel::Outcome::Accepted);
        })
        .unwrap();
    }
    drop(o);
    let mut o = Stored::open(store.clone(), open).unwrap();
    let mut cost = |request: http::Request, events: usize| {
        store.1.store(0, std::sync::atomic::Ordering::Relaxed);
        let answer = o
            .update(|o| http::observer(o, &mut Endpoints::new(), &mut Mailbox::new(), &request, DT))
            .unwrap();
        assert_eq!(http::messages(&answer).unwrap().len(), events);
        store.1.load(std::sync::atomic::Ordering::Relaxed)
    };
    let one = |n| http::Request::get(&format!("/query?typ=tel&reg={registry}&vcid={}", named(n)));
    [
        cost(one(credentials / 2), 2),
        cost(one(credentials), 1),
        cost(http::registry_page(&registry, Some(&named(3)), 2), 2),
    ]
}

/// The load run of 25 December 2026: a lookup of one credential read the whole registry, and
/// became slower with each credential issued.
#[test]
fn a_request_for_a_credential_reads_no_more_of_a_large_registry_than_of_a_small_one() {
    let (small, large) = (registry_reads(40), registry_reads(800));
    println!("records read, of 40 credentials {small:?}, of 800 {large:?}");
    for (what, reads) in ["held", "not held", "part"].iter().zip(large) {
        assert!(
            reads <= 80,
            "{what} reads {reads} records of 800 credentials"
        );
    }
}
