//! Adversarial protocol scenarios of the test plan, section 4: recovery races (4.5), delegation
//! (4.6), credentials (4.8) and passkey-held keys (4.10). Each test plays one attack through,
//! step by step, and ends with the attack refused (not accepted, and the state as it was) or
//! recorded as evidence (the duplicity stored and reported, never silently accepted).
//!
//! Where a test elsewhere already plays part of a scenario through, a comment names it.

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::api::call;
use openkeri::event::{
    incept, interact, receipt, rotate, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::{self, Blinded, State, Transaction};
use openkeri::said::{Kind, Sad};
use openkeri::salt::Tier;
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::tel::{self, Status};
use openkeri::threshold::Threshold;
use openkeri::verify::{self, Held, Report};
use serde_json::{json, Value};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness(n: u8) -> Signer {
    Signer::from_seed(&[200 + n; 32], false)
}

fn commit(n: u8) -> String {
    key_digest(&signer(n).public_key())
}

fn signed(event: &Event, by: &Signer) -> Message {
    Message::new(event.clone(), vec![by.sign_indexed(&event.raw, 0)])
}

fn a_seal(event: &Event) -> Value {
    seal(event.pre(), event.sn().unwrap(), event.said())
}

/// The log written to a store and opened again holds what it held: the same events in the
/// same first-seen order, the same forks, the same superseded events and the same escrow.
fn reopens(log: &Log) {
    use openkeri::store::{Memory, Stored};
    let (_, store) = Stored::new(log.clone(), Memory::new())
        .unwrap()
        .into_parts();
    let again = Log::open(&store).unwrap();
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
    }
    let order = |e: &openkeri::kel::Escrowed| e.message.encode_bytes().unwrap();
    let mut waiting = (again.escrowed().to_vec(), log.escrowed().to_vec());
    waiting.0.sort_by_key(order);
    waiting.1.sort_by_key(order);
    assert_eq!(waiting.0, waiting.1);
}

/// An identifier whose key `k` is `signer(base + k)`, with the witnesses `witness(n)` for each
/// `n` in `witnesses`, all of whose receipts an event needs. It holds what its controller knows:
/// the place its log has reached.
#[derive(Clone)]
struct Party {
    base: u8,
    k: u8,
    pre: String,
    sn: u128,
    prior: String,
    delegator: Option<String>,
    witnesses: Vec<u8>,
}

impl Party {
    fn start(base: u8, delegator: Option<&str>, witnesses: &[u8]) -> (Self, Event) {
        let icp = incept(&Inception {
            delegator: delegator.map(String::from),
            witnesses: witnesses.iter().map(|n| witness(*n).public_key()).collect(),
            witness_threshold: witnesses.len() as u64,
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
            witnesses: witnesses.to_vec(),
        };
        (party, icp)
    }

    fn new(base: u8, log: &mut Log) -> Self {
        let (mut party, icp) = Self::start(base, None, &[]);
        party.accept(&icp, log);
        party
    }

    /// The event signed by the key that signs its kind: the next key for a rotation.
    fn sign(&self, event: &Event) -> Message {
        let k = match event.ilk() {
            "rot" | "drt" => self.k + 1,
            _ => self.k,
        };
        signed(event, &signer(self.base + k))
    }

    fn receipt_by(&self, event: &Event, n: u8) -> openkeri::cesr::IndexedSignature {
        let index = self.witnesses.iter().position(|w| *w == n).unwrap() as u32;
        witness(n).sign_indexed(&event.raw, index)
    }

    /// The signed event with the receipts of the witnesses `by`.
    fn receipted(&self, event: &Event, by: &[u8]) -> Message {
        let mut message = self.sign(event);
        message.witness_signatures = by.iter().map(|n| self.receipt_by(event, *n)).collect();
        message
    }

    /// A receipt message for `event` from the witnesses `by`.
    fn receipt_message(&self, event: &Event, by: &[u8]) -> Message {
        let mut message = Message::new(
            receipt(event.pre(), event.sn().unwrap(), event.said()).unwrap(),
            vec![],
        );
        message.witness_signatures = by.iter().map(|n| self.receipt_by(event, *n)).collect();
        message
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
            witness_threshold: self.witnesses.len() as u64,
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

    fn step(&mut self, event: &Event) {
        if matches!(event.ilk(), "rot" | "drt") {
            self.k += 1;
        }
        self.sn = event.sn().unwrap();
        self.prior = event.said().into();
    }

    /// Has `log` accept `event`, receipted by every witness, and steps on.
    fn accept(&mut self, event: &Event, log: &mut Log) {
        let message = self.receipted(event, &self.witnesses.clone());
        assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
        self.step(event);
    }

    /// Anchors `of` in an interaction, accepted into `log`.
    fn anchor(&mut self, of: &[&Event], log: &mut Log) -> Event {
        let ixn = self.ixn(of.iter().map(|e| a_seal(e)).collect());
        self.accept(&ixn, log);
        ixn
    }
}

/// The digest of the event the log of `pre` holds at `sn`.
fn held_at(log: &Log, pre: &str, sn: u128) -> String {
    log.kel(pre)
        .unwrap()
        .event_at(sn)
        .unwrap()
        .unwrap()
        .said()
        .to_string()
}

/// What can be compared of a log before and after an attack: its state, its events in
/// first-seen order, its forks and its superseded events.
type Snapshot = (Value, Vec<Message>, Vec<Message>, Vec<Message>);

fn snapshot(log: &Log, pre: &str) -> Snapshot {
    let kel = log.kel(pre).unwrap();
    let state = kel.state().unwrap();
    (
        json!([state.sn.to_string(), state.said, state.keys, state.next]),
        kel.replay()
            .map(|seen| seen.unwrap().1.into_owned())
            .collect(),
        kel.forks().unwrap().to_vec(),
        kel.superseded().unwrap().to_vec(),
    )
}

/// `message` with the receipts of witnesses 0 and 1, at places 0 and 1.
fn witnessed(mut message: Message) -> Message {
    message.witness_signatures = vec![
        witness(0).sign_indexed(&message.event.raw, 0),
        witness(1).sign_indexed(&message.event.raw, 1),
    ];
    message
}

// ---- 4.5 Recovery races ----
//
// KERI, superseding recovery, rule A0: "Any rotation event may supersede an interaction event at
// the same sn where that interaction event is not before any other rotation event." Rule A1: "A
// non-delegated rotation may not supersede another rotation at the same sn." Rule A2: "An
// interaction event may not supersede any event."
//
// `rules::a_rotation_supersedes_interactions_and_recovers_the_log` plays the plain case, with no
// witnesses and the interactions first. `rules::rule_recovery_only_where_no_rotation_is_accepted_there_or_later`
// plays a rotation that comes after a later rotation. The races below add witnesses, both
// orders of arrival, a recovery that waits for its receipts while the interactions come, and
// late receipts.

/// The interactions come first, fully receipted, and the recovery rotation after them. While
/// the rotation lacks a receipt it waits and changes nothing. With it, it supersedes both.
#[test]
fn a_recovery_rotation_supersedes_receipted_interactions_that_came_first() {
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, None, &[0, 1]);
    party.accept(&icp, &mut log);
    let at_zero = party.clone();

    // Whoever took the signing key anchors two interactions, and both witnesses receipt them.
    let bad1 = party.ixn(vec![json!({ "d": icp.said() })]);
    party.accept(&bad1, &mut log);
    let bad2 = party.ixn(vec![]);
    party.accept(&bad2, &mut log);
    let before = snapshot(&log, &party.pre);

    // The controller's rotation at sequence number 1, with one receipt of the two it needs.
    let recovery = at_zero.rot(vec![]);
    assert_eq!(
        log.receive(at_zero.receipted(&recovery, &[0]), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    // While it waits, it changes nothing: the interactions stand.
    assert_eq!(snapshot(&log, &party.pre), before);

    // The second receipt comes: the rotation supersedes both interactions. No fork is
    // recorded, because recovery is not duplicity.
    log.receive(at_zero.receipt_message(&recovery, &[1]), Source::Remote)
        .unwrap();
    assert!(log.escrowed().is_empty(), "{:?}", log.escrowed());
    let kel = log.kel(&party.pre).unwrap();
    assert_eq!(kel.state().unwrap().sn, 1);
    assert_eq!(kel.state().unwrap().said, recovery.said());
    assert_eq!(kel.state().unwrap().keys, vec![signer(2).public_key()]);
    let superseded_events = kel.superseded().unwrap();
    let superseded: Vec<&str> = superseded_events.iter().map(|m| m.event.said()).collect();
    assert_eq!(superseded, [bad1.said(), bad2.said()]);
    assert!(!kel.is_duplicitous());
    drop(kel);
    let mut party = at_zero;
    party.step(&recovery);

    // The superseded interactions come again, receipted: refused, held in no escrow, no fork.
    let after = snapshot(&log, &party.pre);
    for bad in [&bad1, &bad2] {
        let again = witnessed(signed(bad, &signer(1)));
        assert!(log.process(again.clone()).is_err());
        assert!(log.receive(again, Source::Remote).is_err());
    }
    // A late receipt of a superseded interaction cannot bring it back: nothing supersedes the
    // rotation that holds its place.
    let late = party.receipt_message(&bad1, &[1]);
    assert!(log
        .receive(late, Source::Remote)
        .unwrap_err()
        .0
        .contains("nothing can supersede"));
    // The stolen signing key no longer signs: an interaction after the recovery is refused.
    let stolen = interact(&party.pre, 2, recovery.said(), vec![]).unwrap();
    assert!(log
        .receive(witnessed(signed(&stolen, &signer(1))), Source::Remote)
        .is_err());
    assert!(log.escrowed().is_empty());
    assert_eq!(snapshot(&log, &party.pre), after);

    // Rule A1: a second rotation at sequence number 1, signed with the same committed key, does
    // not supersede the recovery. It is a fork, recorded as evidence.
    let again = Party {
        sn: 0,
        k: 0,
        prior: icp.said().into(),
        ..party.clone()
    }
    .rot_to(9, vec![]);
    assert_eq!(
        log.process(witnessed(signed(&again, &signer(2)))).unwrap(),
        Outcome::Duplicitous
    );
    let kel = log.kel(&party.pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), recovery.said());
    assert!(kel.is_duplicitous());
    assert_eq!(kel.forks().unwrap()[0].event.said(), again.said());
    drop(kel);
    reopens(&log);
}

/// The recovery rotation comes first, and the interactions it would have superseded come after
/// it, fully receipted. Rule A2: they supersede nothing. They are refused, wait in no escrow,
/// and are no fork.
#[test]
fn interactions_that_come_after_the_recovery_rotation_are_refused() {
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, None, &[0, 1]);
    party.accept(&icp, &mut log);
    let at_zero = party.clone();
    let bad1 = party.ixn(vec![]);
    party.step(&bad1);
    let bad2 = party.ixn(vec![]);

    let mut party = at_zero.clone();
    let recovery = party.rot(vec![]);
    party.accept(&recovery, &mut log);
    let after = snapshot(&log, &party.pre);

    for bad in [&bad1, &bad2] {
        let message = at_zero.receipted(bad, &[0, 1]);
        assert!(log.process(message.clone()).is_err());
        assert!(log.receive(message, Source::Remote).is_err());
    }
    assert!(log.escrowed().is_empty(), "{:?}", log.escrowed());
    assert_eq!(snapshot(&log, &party.pre), after);
    assert!(!log.kel(&party.pre).unwrap().is_duplicitous());
    // Their receipts are refused too.
    assert!(log
        .receive(at_zero.receipt_message(&bad1, &[0]), Source::Remote)
        .is_err());
    assert_eq!(snapshot(&log, &party.pre), after);
    reopens(&log);
}

/// The race itself: the recovery rotation arrives first but waits for a receipt, the
/// interactions arrive fully receipted while it waits and are accepted, then the missing
/// receipt comes. The log ends as it ends when the rotation comes last.
#[test]
fn a_recovery_waiting_for_its_receipts_ends_as_if_it_came_last() {
    let (mut party, icp) = Party::start(1, None, &[0, 1]);
    let mut log = Log::new();
    party.accept(&icp, &mut log);
    let at_zero = party.clone();
    let bad1 = party.ixn(vec![]);
    party.step(&bad1);
    let bad2 = party.ixn(vec![]);
    let recovery = at_zero.rot(vec![]);

    let mut racing = log.clone();
    assert_eq!(
        racing
            .receive(at_zero.receipted(&recovery, &[0]), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    for bad in [&bad1, &bad2] {
        assert_eq!(
            racing
                .receive(at_zero.receipted(bad, &[0, 1]), Source::Remote)
                .unwrap(),
            Outcome::Accepted
        );
    }
    racing
        .receive(at_zero.receipt_message(&recovery, &[1]), Source::Remote)
        .unwrap();

    let mut ordered = log;
    for bad in [&bad1, &bad2] {
        ordered
            .receive(at_zero.receipted(bad, &[0, 1]), Source::Remote)
            .unwrap();
    }
    ordered
        .receive(at_zero.receipted(&recovery, &[0, 1]), Source::Remote)
        .unwrap();

    for log in [&racing, &ordered] {
        let kel = log.kel(&at_zero.pre).unwrap();
        assert_eq!(kel.state().unwrap().said, recovery.said());
        assert_eq!(kel.superseded().unwrap().len(), 2);
        assert!(!kel.is_duplicitous());
        assert!(log.escrowed().is_empty());
    }
    reopens(&racing);
}

// ---- 4.5 Recovery races, delegated ----
//
// KERI, superseding recovery, rule B: "A delegated rotation may supersede the latest seen
// delegated rotation at the same sn" under B1, "the sn of the superseding event's delegation is
// higher than the superseded event's delegation", B2, the same delegating event with the
// superseding seal later in its list, or B3, "the superseding rotation's delegating event is
// itself a superseding rotation of the superseded rotations delegating interaction event". Rule
// C: "IF Neither A nor B is satisfied, then recursively apply rules A. and B. to the delegating
// events of those delegating events", and C1: where the root is reached without either, "the
// superseding rotation is discarded."
//
// `k5::a_delegator_recovers_a_delegate_by_anchoring_a_later_rotation` plays B1, and an earlier
// delegated rotation that can no longer be superseded. `k5::of_two_rotations_one_event_delegates_the_later_seal_holds`
// plays B2 in both orders, and an earlier anchor. `k5::recovery_reaches_down_from_the_log_where_a_rule_is_met`
// plays B3, rule C through three logs, and A1. The tests below play the boundaries those leave.

/// A delegator and its delegate, the delegated inception anchored and accepted.
fn delegation(log: &mut Log) -> (Party, Party) {
    let mut delegator = Party::new(1, log);
    let (mut child, dip) = Party::start(20, Some(&delegator.pre), &[]);
    delegator.anchor(&[&dip], log);
    child.accept(&dip, log);
    (delegator, child)
}

/// The delegator anchors the delegate's own rotation at sequence number 2. Then whoever holds
/// both the delegator's signing key and the delegate's next key anchors their own version of the
/// rotation at 3, and the delegator recovers its log with a rotation at 3 that anchors nothing.
///
/// Whether the delegate's own rotation supersedes the taken one must not depend on the order a
/// validator saw them in. Its delegating event, at 2, is earlier than the taken one's, at 3 (not
/// B1), is another event (not B2), and is no rotation that superseded the taken one's delegating
/// interaction (not B3). The delegator is the root (C1). So it supersedes nothing, whether it
/// comes after the taken one or came before it. keripy 1.3.6 does the same:
/// `Kever.validateDelegation` climbs from the two delegating events to their delegators, finds
/// none, and leaves the event in escrow.
///
/// The delegate recovers as the rules mean it to: the delegator anchors a new rotation of the
/// delegate after its recovery, which supersedes the taken one by B1, in either order.
#[test]
fn a_delegated_rotation_anchored_before_the_delegators_recovery_does_not_supersede() {
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let own = child.rot(vec![]);
    let taken = child.rot_to(99, vec![]);
    let own_anchor = delegator.anchor(&[&own], &mut log);
    let before_theft = delegator.clone();
    let taken_anchor = delegator.anchor(&[&taken], &mut log);
    let recovery = before_theft.rot(vec![]);
    let mut recovered = before_theft.clone();
    recovered.step(&recovery);
    assert_eq!(own_anchor.sn().unwrap(), 2);
    assert_eq!(taken_anchor.sn().unwrap(), 3);

    // Validator one sees the delegate's own rotation first, then the taken one, which supersedes
    // it by B1 while the delegator's log holds the interaction at 3. Then the delegator recovers.
    let mut one = log.clone();
    assert_eq!(one.process(child.sign(&own)).unwrap(), Outcome::Accepted);
    assert_eq!(
        one.process(child.sign(&taken)).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(
        one.process(before_theft.sign(&recovery)).unwrap(),
        Outcome::Recovered(1)
    );
    // The own rotation was superseded, and does not come back.
    assert!(one.process(child.sign(&own)).is_err());
    assert_eq!(held_at(&one, &child.pre, 1), taken.said());

    // Validator two sees the taken rotation first, then the delegator's recovery, then the own
    // rotation. Its anchor at 2 is later than the taken one's at 3 by no rule: it is no
    // recovery. Validly signed and anchored, it is recorded as a fork.
    let mut two = log.clone();
    assert_eq!(two.process(child.sign(&taken)).unwrap(), Outcome::Accepted);
    assert_eq!(
        two.process(before_theft.sign(&recovery)).unwrap(),
        Outcome::Recovered(1)
    );
    let before = snapshot(&two, &child.pre);
    assert_eq!(two.process(child.sign(&own)).unwrap(), Outcome::Duplicitous);
    let after = snapshot(&two, &child.pre);
    assert_eq!((after.0, after.1, after.3), (before.0, before.1, before.3));
    assert_eq!(held_at(&two, &child.pre, 1), taken.said());

    // Both validators hold the same key state for the delegate.
    assert_eq!(
        one.kel(&child.pre).unwrap().state(),
        two.kel(&child.pre).unwrap().state()
    );

    // The delegate recovers through the delegator: an interaction at 4 of the recovered
    // delegator anchors a new rotation of the delegate, later than the taken one's anchor (B1).
    let fresh = child.rot_to(77, vec![]);
    for log in [&mut one, &mut two] {
        recovered.clone().anchor(&[&fresh], log);
        assert_eq!(
            log.process(child.sign(&fresh)).unwrap(),
            Outcome::Recovered(1)
        );
        assert_eq!(held_at(log, &child.pre, 1), fresh.said());
    }
    reopens(&one);
    reopens(&two);
}

/// The other side of that boundary: the delegator's recovery rotation is at an earlier sequence
/// number than the interaction that anchored the taken rotation, and supersedes it with
/// everything after it. A delegated rotation that the recovery rotation anchors supersedes the
/// taken one: its delegating event is the rotation that superseded the taken one's (B3).
#[test]
fn a_delegated_rotation_anchored_in_the_delegators_recovery_supersedes_from_an_earlier_place() {
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let at_one = delegator.clone();
    // The delegator's signing key is taken: an interaction at 2, then the taken rotation's
    // anchor at 3.
    delegator.anchor(&[], &mut log);
    let taken = child.rot_to(99, vec![]);
    delegator.anchor(&[&taken], &mut log);
    assert_eq!(log.process(child.sign(&taken)).unwrap(), Outcome::Accepted);

    // The delegator recovers at 2, superseding both interactions, and anchors the delegate's own
    // rotation in the recovery rotation itself.
    let own = child.rot(vec![]);
    let recovery = at_one.rot(vec![a_seal(&own)]);
    assert_eq!(
        log.process(at_one.sign(&recovery)).unwrap(),
        Outcome::Recovered(2)
    );
    assert_eq!(
        log.process(child.sign(&own)).unwrap(),
        Outcome::Recovered(1)
    );
    let kel = log.kel(&child.pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), own.said());
    assert!(!kel.is_duplicitous());
    drop(kel);
    reopens(&log);
}

/// A delegated rotation anchored only in a version of the delegator's event that the
/// delegator's log holds as a fork is not delegated: it waits, and supersedes nothing.
#[test]
fn a_delegated_rotation_anchored_in_a_fork_of_the_delegator_waits() {
    let mut log = Log::new();
    let (delegator, child) = delegation(&mut log);
    let taken = child.rot_to(99, vec![]);
    let own = child.rot(vec![]);
    // Two versions of the delegator's interaction at 2: the first anchors the taken rotation
    // and is accepted, the second anchors the own rotation and is a fork.
    let first = delegator.ixn(vec![a_seal(&taken)]);
    let second = delegator.ixn(vec![a_seal(&own)]);
    assert_eq!(
        log.process(delegator.sign(&first)).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(
        log.process(delegator.sign(&second)).unwrap(),
        Outcome::Duplicitous
    );
    assert!(log.kel(&delegator.pre).unwrap().is_duplicitous());
    assert_eq!(log.process(child.sign(&taken)).unwrap(), Outcome::Accepted);
    let before = snapshot(&log, &child.pre);
    assert_eq!(
        log.receive(child.sign(&own), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    assert_eq!(snapshot(&log, &child.pre), before);
    reopens(&log);
}

// ---- 4.6 Delegation ----
//
// KERI: a delegated event is valid only when "the delegator's KEL anchors" a seal of it, a key
// event seal of exactly the delegated event's identifier, sequence number and digest.
// `k5::a_delegated_event_waits_for_its_delegators_seal` and
// `rules::rule_escrow_a_delegated_event_its_delegator_has_not_yet_anchored` play a delegated
// inception that waits and is then anchored; `kel_refusals` refuses a seal source couple that the
// delegator's log does not reach. The tests below play a delegate that acts alone, seals of the
// wrong event, and a delegator that is itself duplicitous.

/// A delegated inception, and a delegated rotation over an interaction, with no seal in the
/// delegator's log. Neither is accepted, from a remote or a local source, however many of the
/// delegator's events come; both wait, and change nothing.
#[test]
fn a_delegate_acting_without_its_delegators_seal_waits_and_is_never_accepted() {
    let mut log = Log::new();
    let mut delegator = Party::new(1, &mut log);
    let (child, dip) = Party::start(20, Some(&delegator.pre), &[]);

    // The inception, from each source: refused by `process`, held by `receive`.
    assert!(log.process(child.sign(&dip)).is_err());
    assert!(log.process_local(child.sign(&dip)).is_err());
    assert_eq!(
        log.receive(child.sign(&dip), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    assert_eq!(
        log.receive(child.sign(&dip), Source::Local).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    // The delegator's log goes on without anchoring it: an interaction, a rotation, and an
    // interaction whose data is a map with the seal's labels and one more, which is data.
    delegator.anchor(&[], &mut log);
    let rot = delegator.rot(vec![]);
    delegator.accept(&rot, &mut log);
    let mut data = a_seal(&dip);
    data["x"] = json!("data");
    let ixn = delegator.ixn(vec![data]);
    delegator.accept(&ixn, &mut log);
    assert!(log.kel(&child.pre).is_none());
    assert!(log
        .escrowed()
        .iter()
        .all(|e| e.reason == Escrow::Delegation));

    // A validator that controls the delegator takes its local events, and still asks for the seal.
    let mut own = log.clone();
    own.own(&delegator.pre);
    assert!(own.process_local(child.sign(&dip)).is_err());
    assert!(own.kel(&child.pre).is_none());

    // Anchored at last, it is accepted, which shows what it waited for.
    delegator.anchor(&[&dip], &mut log);
    assert!(log.kel(&child.pre).is_some());
    assert!(log.escrowed().is_empty());
    let mut child = child;
    child.step(&dip);

    // The delegate's interaction, then a delegated rotation over it with no seal: the rotation
    // supersedes nothing. It waits, and the log stays as it was.
    let ixn = child.ixn(vec![]);
    let at_zero = child.clone();
    child.accept(&ixn, &mut log);
    let before = snapshot(&log, &child.pre);
    let drt = at_zero.rot(vec![]);
    assert!(log.process(at_zero.sign(&drt)).is_err());
    assert_eq!(
        log.receive(at_zero.sign(&drt), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    // And at the end of the log.
    let next = child.rot(vec![]);
    assert_eq!(
        log.receive(child.sign(&next), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    delegator.anchor(&[], &mut log);
    assert_eq!(snapshot(&log, &child.pre), before);
    assert_eq!(log.escrowed().len(), 2);
    reopens(&log);
}

/// The delegator anchors a seal that names the wrong event: another digest, another sequence
/// number, another identifier. None anchors the delegated rotation, which waits. A seal source
/// couple that points at an event that does not seal it is refused.
#[test]
fn a_seal_of_the_wrong_event_anchors_nothing() {
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let ixn = child.ixn(vec![]);
    let mut stepped = child.clone();
    stepped.accept(&ixn, &mut log);
    let drt = stepped.rot(vec![]);
    let before = snapshot(&log, &child.pre);
    assert_eq!(
        log.receive(stepped.sign(&drt), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );

    let sibling = stepped.rot_to(99, vec![]);
    let wrong = [
        // The digest of another rotation at the same place.
        seal(&child.pre, 2, sibling.said()),
        // The digest of the interaction it follows.
        seal(&child.pre, 2, ixn.said()),
        // The right digest at another sequence number.
        seal(&child.pre, 1, drt.said()),
        seal(&child.pre, 3, drt.said()),
        // The right sequence number and digest under another identifier.
        seal(&delegator.pre, 2, drt.said()),
    ];
    for seal in wrong {
        let anchoring = delegator.ixn(vec![seal]);
        delegator.accept(&anchoring, &mut log);
        assert_eq!(snapshot(&log, &child.pre), before);
        assert_eq!(log.escrowed().len(), 1, "{:?}", log.escrowed());
    }
    // Another identifier anchors the right seal: it is not the delegator.
    let mut other = Party::new(60, &mut log);
    other.anchor(&[&drt], &mut log);
    assert_eq!(snapshot(&log, &child.pre), before);

    // A seal source couple that names a delegator event that does not seal it is refused.
    let last = delegator.prior.clone();
    let mut pointed = stepped.sign(&drt);
    pointed.seal_source = Some((delegator.sn, last));
    assert!(log.process(pointed.clone()).is_err());
    assert_eq!(snapshot(&log, &child.pre), before);

    // The right seal cures it.
    let anchoring = delegator.anchor(&[&drt], &mut log);
    assert!(log.escrowed().is_empty(), "{:?}", log.escrowed());
    assert_eq!(held_at(&log, &child.pre, 2), drt.said());
    // Now held, a copy that points at another of the delegator's events adds nothing: the
    // event stays as it was, with the couple of the event that anchors it.
    assert_eq!(log.process(pointed).unwrap(), Outcome::Duplicate);
    let held = log
        .kel(&child.pre)
        .unwrap()
        .message_at(2)
        .unwrap()
        .unwrap()
        .into_owned();
    assert_eq!(
        held.seal_source,
        Some((anchoring.sn().unwrap(), anchoring.said().to_string()))
    );
    reopens(&log);
}

/// Two versions of the delegator's interaction at one sequence number, each anchoring another
/// delegated inception. Each validator takes the version it saw first, records the other as a
/// fork, and accepts the delegate that version anchors and no other. The delegate anchored only
/// in the fork waits.
#[test]
fn a_duplicitous_delegator_delegates_through_the_version_held_and_no_other() {
    let mut start = Log::new();
    let delegator = Party::new(1, &mut start);
    let (a, dip_a) = Party::start(20, Some(&delegator.pre), &[]);
    let (b, dip_b) = Party::start(40, Some(&delegator.pre), &[]);
    let version_a = delegator.ixn(vec![a_seal(&dip_a)]);
    let version_b = delegator.ixn(vec![a_seal(&dip_b)]);

    for (first, second, held, waiting) in [
        (&version_a, &version_b, (&a, &dip_a), (&b, &dip_b)),
        (&version_b, &version_a, (&b, &dip_b), (&a, &dip_a)),
    ] {
        let mut log = start.clone();
        // The delegated inceptions come first and wait.
        for (party, dip) in [(&a, &dip_a), (&b, &dip_b)] {
            assert_eq!(
                log.receive(party.sign(dip), Source::Remote).unwrap(),
                Outcome::Escrowed(Escrow::Delegation)
            );
        }
        assert_eq!(
            log.receive(delegator.sign(first), Source::Remote).unwrap(),
            Outcome::Accepted
        );
        assert_eq!(
            log.receive(delegator.sign(second), Source::Remote).unwrap(),
            Outcome::Duplicitous
        );
        let kel = log.kel(&delegator.pre).unwrap();
        assert!(kel.is_duplicitous());
        assert_eq!(kel.event_at(1).unwrap().unwrap().said(), first.said());
        assert_eq!(kel.forks().unwrap()[0].event.said(), second.said());
        drop(kel);
        assert_eq!(held_at(&log, &held.0.pre, 0), held.1.said());
        assert!(log.kel(&waiting.0.pre).is_none());
        assert_eq!(log.escrowed().len(), 1);
        assert_eq!(log.escrowed()[0].message.event.said(), waiting.1.said());
        // The second version, sent again, adds nothing, and the delegate it anchors still waits.
        assert_eq!(
            log.receive(delegator.sign(second), Source::Remote).unwrap(),
            Outcome::Duplicitous
        );
        assert_eq!(log.kel(&delegator.pre).unwrap().forks().unwrap().len(), 1);
        assert!(log.kel(&waiting.0.pre).is_none());
        reopens(&log);
    }
}

/// A seal source couple that points at a later event of the delegator's log that also anchors
/// the seal. KERI: "A Validator MUST be given or find the delegating seal in the delegator's
/// KEL before the event may be accepted as valid." Any accepted event that holds the seal is in
/// that log, so the couple may point at any of them; keripy 1.3.6 (`Kever.validateDelegation`)
/// accepts a couple that points at any such event too. The log places the delegation at the
/// first anchor all the same, and stores that couple, so that whether a rival rotation
/// supersedes it (rule B1) does not hang on the couple the sender chose.
#[test]
fn a_seal_source_couple_may_point_at_any_event_that_anchors_the_seal() {
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let drt = child.rot(vec![]);
    let rival = child.rot_to(99, vec![]);
    // The delegator anchors the rotation at 2, a rival rotation at 3, and the rotation again at 4.
    let first = delegator.anchor(&[&drt], &mut log);
    delegator.anchor(&[&rival], &mut log);
    let again = delegator.anchor(&[&drt], &mut log);
    let nothing = delegator.anchor(&[], &mut log);
    assert_eq!((first.sn().unwrap(), again.sn().unwrap()), (2, 4));

    let with_couple = |at: &Event| {
        let mut message = child.sign(&drt);
        message.seal_source = Some((at.sn().unwrap(), at.said().to_string()));
        message
    };
    // A couple that points at an event that does not anchor the seal is refused.
    assert!(log.clone().process(with_couple(&nothing)).is_err());

    // Pointed at the later anchor, at the first, or at none, the rotation is accepted, stored
    // with the couple of the first anchor, and superseded by the rival rotation, whose anchor at 3
    // is later than the one at 2 (B1).
    for message in [with_couple(&again), with_couple(&first), child.sign(&drt)] {
        let mut log = log.clone();
        assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
        let held = log
            .kel(&child.pre)
            .unwrap()
            .message_at(1)
            .unwrap()
            .unwrap()
            .into_owned();
        assert_eq!(
            held.seal_source,
            Some((first.sn().unwrap(), first.said().to_string()))
        );
        reopens(&log);
        assert_eq!(
            log.process(child.sign(&rival)).unwrap(),
            Outcome::Recovered(1)
        );
        assert_eq!(held_at(&log, &child.pre, 1), rival.said());
        reopens(&log);
    }
}

/// The delegator's event that anchored a delegated rotation is later superseded by the
/// delegator's recovery. The delegated rotation stays accepted.
///
/// KERI, superseding recovery: "anytime the sealing (anchoring) event in the delegator's KEL may
/// be superseded by another event, then the delegator and Delegatee may execute a superseding
/// recovery of an establishment event in the Delegatee's KEL". The recovery is theirs to make,
/// with a new delegated rotation (rule B3 where the delegator's recovery rotation anchors it, B1
/// where a later event does); nothing undoes the rotation before then: "Once an event has been
/// first seen, it is always seen and can't be unseen." keripy 1.3.6 does the same. A validator
/// that first sees the rotation after the recovery finds no anchor in the delegator's log, and
/// the rotation waits: keripy's `validateDelegation` looks for the anchor among the events
/// that have not been superseded too.
#[test]
fn a_delegated_rotation_stays_when_the_delegators_recovery_supersedes_its_anchor() {
    let mut log = Log::new();
    let (mut delegator, child) = delegation(&mut log);
    let at_one = delegator.clone();
    let drt = child.rot(vec![]);
    let fresh = log.clone();
    delegator.anchor(&[&drt], &mut log);
    assert_eq!(log.process(child.sign(&drt)).unwrap(), Outcome::Accepted);
    let before = snapshot(&log, &child.pre);

    let recovery = at_one.rot(vec![]);
    assert_eq!(
        log.process(at_one.sign(&recovery)).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(
        log.kel(&delegator.pre).unwrap().superseded().unwrap().len(),
        1
    );
    assert_eq!(snapshot(&log, &child.pre), before);
    assert_eq!(held_at(&log, &child.pre, 1), drt.said());
    assert!(!log.kel(&child.pre).unwrap().is_duplicitous());
    reopens(&log);

    // A validator that takes the delegator's recovered log, then the rotation.
    let mut late = fresh;
    assert_eq!(
        late.process(at_one.sign(&recovery)).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(
        late.receive(child.sign(&drt), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    assert_eq!(late.kel(&child.pre).unwrap().state().unwrap().sn, 0);
}

// ---- Restarts ----

/// A log opened with names of its own that its store does not hold yet (`Log::open_owning`,
/// `Log::open_through_owning`) writes them with its next changes, as [`Log::own`] does. It takes a witnessed
/// inception locally on the controller's signature alone, as a witness of it does; the store
/// then opens again with no name given, and the inception holds. Were the names not written,
/// the replay would ask for the witness receipt the log never needed.
#[test]
fn a_log_opened_with_names_of_its_own_writes_them_to_its_store() {
    use openkeri::store::{Memory, Shared, Stored};
    let (_, icp) = Party::start(1, None, &[0]);
    let own = witness(0).public_key();
    let opens: [fn(&Shared<Memory>, &str) -> Log; 2] = [
        |store, own| Log::open_owning(store, &[own]).unwrap(),
        |store, own| Log::open_through_owning(store, 4, &[own]).unwrap(),
    ];
    for open in opens {
        let shared = Shared::new(Memory::new());
        let mut stored = Stored::new(open(&shared, &own), shared.clone()).unwrap();
        let outcome = stored
            .update(|log| log.process_local(signed(&icp, &signer(1))))
            .unwrap();
        assert_eq!(outcome.unwrap(), Outcome::Accepted);
        let again = Log::open(&shared).unwrap();
        assert_eq!(again.kel(icp.pre()).unwrap().state().unwrap().sn, 0);
        assert!(again.owns(&own));
    }
}

// ---- Jurors ----

/// Two versions of a rotation at one sequence number, the second naming other witnesses: it cuts
/// witness 0 and adds witness 2. A receipt of the second version counts against the witnesses it
/// names, [1, 2], where the signature at place 1 is witness 2's; the version first seen names
/// [0, 1]. A juror that checked the receipt against the first version's list would refuse
/// witness 2's receipt, and keep witness 1's signature placed where the second version names
/// witness 2, which then fails the judge. KERI: "A set of witness-indexed signatures on an
/// interaction, inception, or rotation (delegated or not) for which the effective witness list
/// is not empty MUST satisfy the current witness threshold": the list is that of the event
/// itself.
#[test]
fn a_juror_checks_a_receipt_of_the_other_rotation_against_the_witnesses_it_names() {
    use openkeri::watch::{judge, Juror, Verdict};
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, None, &[0, 1]);
    party.accept(&icp, &mut log);
    let judges_log = log.clone();
    let held = party.rot(vec![]);
    let other = rotate(&Rotation {
        pre: party.pre.clone(),
        sn: 1,
        prior: party.prior.clone(),
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![commit(3)],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![witness(0).public_key()],
        adds: vec![witness(2).public_key()],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    assert_eq!(
        log.process(party.receipted(&held, &[0, 1])).unwrap(),
        Outcome::Accepted
    );
    let mut forked = party.sign(&other);
    forked.witness_signatures = vec![witness(1).sign_indexed(&other.raw, 0)];
    assert_eq!(log.process(forked).unwrap(), Outcome::Duplicitous);

    let mut juror = Juror::new();
    assert_eq!(juror.examine(&log).unwrap(), 1);
    let receipt_by = |n: u8, place: u32| {
        let mut message = Message::new(receipt(&party.pre, 1, other.said()).unwrap(), vec![]);
        message.witness_signatures = vec![witness(n).sign_indexed(&other.raw, place)];
        message
    };
    // Witness 1 at its place in the first version's list is refused; witness 2 at its place in
    // the second version's is kept.
    assert!(juror.receipt(&receipt_by(1, 1), &log).is_err());
    assert_eq!(juror.receipt(&receipt_by(2, 1), &log).unwrap(), 1);
    let evidence = juror.evidence(&party.pre).unwrap()[0].clone();
    assert_eq!(evidence.other.witness_signatures.len(), 2);
    assert_eq!(
        judge(&judges_log, &evidence),
        Verdict::Duplicitous { sn: 1 }
    );
}

// ---- 4.8 Credentials ----

const DT: &str = "2026-12-06T10:00:00.000000+00:00";
const NONCE: &str = "0ABhY2Rjc3BlY3dvcmtyYXdh";
const SALT: &[u8] = b"acdcspecworkexam";

fn v2() -> Format {
    Format::v2(Kind::Json)
}

fn sad(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

/// What a verifier holds.
struct Verifier {
    log: Log,
    v1: tel::Registries,
    states: registry::Registries,
    held: Vec<Credential>,
    schemas: Vec<Value>,
}

impl Verifier {
    fn new() -> Self {
        Self {
            log: Log::new(),
            v1: tel::Registries::new(),
            states: registry::Registries::new(),
            held: vec![],
            schemas: vec![],
        }
    }

    fn report(&self, credential: &Credential) -> Report {
        let credentials = |said: &str| self.held.iter().find(|c| c.said() == said).cloned();
        let schemas = |said: &str| self.schemas.iter().find(|s| s["$id"] == said).cloned();
        verify::credential_with(
            credential,
            &Held {
                log: &self.log,
                registries: &self.v1,
                states: &self.states,
                credentials: &credentials,
                schemas: (!self.schemas.is_empty()).then_some(&schemas as verify::Schemas),
            },
        )
    }
}

/// An issuer with a registry of the specification, whose events its key event log anchors one
/// interaction at a time.
struct Issuer {
    party: Party,
    rd: String,
    sn: u128,
    prior: String,
}

impl Issuer {
    fn new(base: u8, w: &mut Verifier) -> Self {
        let party = Party::new(base, &mut w.log);
        Self::of(party, w)
    }

    /// The issuer `party`, whose log the verifier holds, with a new registry.
    fn of(mut party: Party, w: &mut Verifier) -> Self {
        let rip = registry::incept(&party.pre, NONCE, DT, v2()).unwrap();
        party.anchor_values(vec![rip.anchor().unwrap()], &mut w.log);
        w.states.process(rip.clone(), &w.log).unwrap();
        Self {
            party,
            rd: rip.said().to_string(),
            sn: 0,
            prior: rip.said().to_string(),
        }
    }

    fn credential(&self, name: &str, edges: Option<Value>) -> Credential {
        let terms = Terms {
            issuer: self.party.pre.clone(),
            schema: SCHEMA_SAID.into(),
            registry: Some(self.rd.clone()),
            dt: DT.into(),
            data: sad(json!({ "name": name })),
            edges,
            ..Terms::default()
        };
        credential_as(&terms, v2()).unwrap()
    }

    /// Publishes a registry event, anchored, to the verifier. Gives the sequence number of
    /// the anchoring key event.
    fn publish(&mut self, event: Transaction, w: &mut Verifier) -> u128 {
        self.party
            .anchor_values(vec![event.anchor().unwrap()], &mut w.log);
        w.states.process(event.clone(), &w.log).unwrap();
        self.sn += 1;
        self.prior = event.said().to_string();
        self.party.sn
    }

    /// States `ts` for the credential with digest `td`, in the open.
    fn state(&mut self, td: &str, ts: &str, w: &mut Verifier) -> u128 {
        let upd = registry::update(&self.rd, self.sn + 1, &self.prior, DT, td, ts, v2()).unwrap();
        self.publish(upd, w)
    }

    /// States what `block` holds, blinded.
    fn blinded(&mut self, block: &Blinded, w: &mut Verifier) -> u128 {
        let bup =
            registry::blind_update(&self.rd, self.sn + 1, &self.prior, DT, &block.d, v2()).unwrap();
        self.publish(bup, w)
    }

    /// Issues a new credential and has the verifier hold it.
    fn issue(&mut self, name: &str, edges: Option<Value>, w: &mut Verifier) -> Credential {
        let made = self.credential(name, edges);
        self.state(made.said(), "issued", w);
        w.held.push(made.clone());
        made
    }
}

impl Party {
    fn anchor_values(&mut self, seals: Vec<Value>, log: &mut Log) {
        let ixn = self.ixn(seals);
        self.accept(&ixn, log);
    }
}

/// A digest that stands for a schema the verifier is not asked to run.
const SCHEMA_SAID: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

/// Every report in the tree under `report`, itself first.
fn all_reports(report: &Report) -> Vec<&Report> {
    let mut out = vec![report];
    for below in report.edges.iter().filter_map(|(_, below)| below.as_ref()) {
        out.extend(all_reports(below));
    }
    out
}

/// A chain whose far end is revoked fails from the revocation on, as of the state of the
/// registry the verifier holds. ACDC: an edge's far credential must itself verify; under `NOT`
/// it must not. Before the revocation is published, and to a verifier that has not taken it in,
/// the chain holds; a revocation the issuer's log does not anchor is refused and changes
/// nothing; a revocation hidden in a blinded event that is not disclosed leaves the state
/// unknown, and the chain does not hold.
#[test]
fn an_edge_to_a_revoked_credential_fails_the_chain_from_the_revocation_on() {
    let mut w = Verifier::new();
    let mut issuer = Issuer::new(1, &mut w);
    let far = issuer.issue("far", None, &mut w);
    let issued_at = issuer.party.sn;
    let near = issuer.issue(
        "near",
        Some(json!({ "d": "", "far": { "n": far.said() } })),
        &mut w,
    );
    let inverted = issuer.issue(
        "inverted",
        Some(json!({ "d": "", "far": { "n": far.said(), "o": "NOT" } })),
        &mut w,
    );
    let report = w.report(&near);
    assert!(report.ok, "{:?}", report.problems);
    assert!(!w.report(&inverted).ok);

    // A revocation the issuer's log does not anchor: refused, and nothing changes.
    let unanchored = registry::update(
        &issuer.rd,
        issuer.sn + 1,
        &issuer.prior,
        DT,
        far.said(),
        "revoked",
        v2(),
    )
    .unwrap();
    assert!(w.states.process(unanchored, &w.log).is_err());
    assert!(w.report(&near).ok);

    // A verifier that took the registry in before the revocation is held to what it holds.
    let before = w.states.clone();
    let revoked_at = issuer.state(far.said(), "revoked", &mut w);
    let report = w.report(&near);
    assert!(!report.ok);
    assert_eq!(
        report.status,
        Status::Issued {
            anchored_at: issued_at + 1
        }
    );
    assert!(report
        .problems
        .contains(&"The credential that the edge 'far' names does not verify.".to_string()));
    let far_report = report.edges[0].1.as_ref().unwrap();
    assert_eq!(
        far_report.status,
        Status::Revoked {
            issued_at,
            revoked_at
        }
    );
    assert!(far_report
        .problems
        .contains(&"The credential is revoked.".to_string()));
    // Under NOT the edge holds once the far credential is revoked.
    let report = w.report(&inverted);
    assert!(report.ok, "{:?}", report.problems);

    let stale = Verifier {
        states: before,
        log: w.log.clone(),
        v1: tel::Registries::new(),
        held: w.held.clone(),
        schemas: vec![],
    };
    assert!(stale.report(&near).ok);

    // Issued again in the open, then revoked behind a blinded event that is not disclosed: the
    // state is not known, and the chain does not hold.
    issuer.state(far.said(), "issued", &mut w);
    assert!(w.report(&near).ok);
    let hidden = Blinded::new(
        &registry::blind(SALT, issuer.sn + 1, Tier::Test).unwrap(),
        far.said(),
        "revoked",
    )
    .unwrap();
    issuer.blinded(&hidden, &mut w);
    let report = w.report(&near);
    assert!(!report.ok);
    assert!(all_reports(&report)
        .iter()
        .any(|r| r.problems.iter().any(|p| p.contains("not disclosed"))));
    // Disclosed, it is a revocation.
    w.states.disclose(&issuer.rd, hidden).unwrap();
    let report = w.report(&near);
    assert!(!report.ok);
    assert!(matches!(
        report.edges[0].1.as_ref().unwrap().status,
        Status::Revoked { .. }
    ));
}

/// A chain that leads back to a credential it passed. Digests make a loop impossible to build
/// honestly (`k6::a_chain_that_leads_back_to_itself_is_reported` plays A to B to A, with a
/// forged answer, and an edge to itself), so the loop here is made of forged credentials whose
/// digests are not their own, three long. It is refused, and the walk ends.
#[test]
fn a_chain_that_loops_through_three_credentials_is_refused() {
    let mut w = Verifier::new();
    let mut issuer = Issuer::new(1, &mut w);
    let made: Vec<Credential> = ["a", "b", "c"]
        .iter()
        .map(|name| {
            issuer.issue(
                name,
                Some(json!({ "d": "", "next": { "n": SCHEMA_SAID } })),
                &mut w,
            )
        })
        .collect();
    // a names b, b names c, c names a.
    let looped: Vec<Credential> = (0..3)
        .map(|i| {
            let mut sad = made[i].sad.clone();
            sad["e"]["next"]["n"] = json!(made[(i + 1) % 3].said());
            Credential { sad, raw: vec![] }
        })
        .collect();
    w.held = looped.clone();
    let report = w.report(&looped[0]);
    assert!(!report.ok);
    let deepest = all_reports(&report);
    assert_eq!(deepest.len(), 3);
    assert!(deepest[2].problems.iter().any(|p| p.contains("no cycle")));
}

/// Edges that fan out and meet again: each credential of a layer names every credential of the
/// layer below. Built honestly, with true digests and no loop, a chain 14 deep and 3 wide
/// reaches its bottom layer by 3^13 paths. The verifier refuses it, and does not hang.
#[test]
fn edges_that_fan_out_and_meet_again_are_refused_without_hanging() {
    let mut w = Verifier::new();
    let mut issuer = Party::new(1, &mut w.log);
    let width = 3;
    let mut layer: Vec<Credential> = Vec::new();
    for depth in 0..14 {
        let edges = (!layer.is_empty()).then(|| {
            let mut edges = json!({ "d": "" });
            for (i, below) in layer.iter().enumerate() {
                edges[format!("e{i}")] = json!({ "n": below.said() });
            }
            edges
        });
        layer = (0..width)
            .map(|i| {
                let terms = Terms {
                    issuer: issuer.pre.clone(),
                    schema: SCHEMA_SAID.into(),
                    dt: DT.into(),
                    data: sad(json!({ "name": format!("{depth}.{i}") })),
                    edges: edges.clone(),
                    ..Terms::default()
                };
                let made = credential_as(&terms, v2()).unwrap();
                issuer.anchor_values(
                    vec![Seal::digest(made.said()).unwrap().to_json()],
                    &mut w.log,
                );
                made
            })
            .collect();
        w.held.extend(layer.iter().cloned());
    }
    let top = layer[0].clone();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let report = w.report(&top);
        let problems: Vec<String> = all_reports(&report)
            .iter()
            .flat_map(|r| r.problems.clone())
            .collect();
        let _ = done.send((report.ok, all_reports(&report).len(), problems));
    });
    let (ok, reports, problems) = wait
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the verifier answers within a minute");
    assert!(!ok);
    assert!(reports <= verify::MAX_CREDENTIALS + 1, "{reports}");
    assert!(
        problems.iter().any(|p| p.contains("more than")),
        "{:?}",
        &problems[..problems.len().min(5)]
    );
}

/// A schema handed to the verifier that is not the schema its digest names: its body changed
/// under the same `$id`, or another schema altogether. The credential is not validated against
/// it, and the verifier says so. Shown inside the credential, a changed schema block does not
/// read as the credential.
#[test]
fn a_schema_that_does_not_match_its_digest_is_refused() {
    let mut w = Verifier::new();
    let mut issuer = Party::new(1, &mut w.log);
    let any = |title: &str| {
        schema::issue(&sad(json!({
            "$id": "", "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": title, "version": "1.0.0", "type": "object",
        })))
        .unwrap()
    };
    let block = any("one");
    let said = schema::said(&block).unwrap().to_string();
    let terms = Terms {
        issuer: issuer.pre.clone(),
        schema: said.clone(),
        dt: DT.into(),
        data: sad(json!({ "name": "held" })),
        ..Terms::default()
    };
    let made = credential_as(&terms, v2()).unwrap();
    issuer.anchor_values(
        vec![Seal::digest(made.said()).unwrap().to_json()],
        &mut w.log,
    );

    w.schemas = vec![Value::Object(block.clone())];
    let report = w.report(&made);
    assert!(report.ok, "{:?}", report.problems);

    // The body changed under the same `$id`.
    let mut changed = block.clone();
    changed["title"] = json!("two");
    w.schemas = vec![Value::Object(changed.clone())];
    let report = w.report(&made);
    assert!(!report.ok);
    assert!(
        report.problems[0].contains("is not the digest of the schema"),
        "{:?}",
        report.problems
    );

    // Another schema with a digest of its own, handed over for this one.
    let lookup = |_: &str| Some(Value::Object(any("other")));
    let report = verify::credential_with(
        &made,
        &Held {
            log: &w.log,
            registries: &w.v1,
            states: &w.states,
            credentials: &|_| None,
            schemas: Some(&lookup),
        },
    );
    assert!(!report.ok);
    assert!(
        report.problems[0].contains("is another schema"),
        "{:?}",
        report.problems
    );

    // The schema shown inside the credential, with its body changed.
    let full = made.expand(&[Value::Object(block)]).unwrap();
    let text = String::from_utf8(full.raw.clone()).unwrap();
    let altered = text.replacen("\"title\":\"one\"", "\"title\":\"two\"", 1);
    assert_ne!(altered, text);
    assert!(Credential::from_bytes(altered.as_bytes()).is_err());
    // A credential built around the changed block reads, but is not validated against it.
    let mut sad_changed = full.sad.clone();
    sad_changed["s"] = Value::Object(changed);
    let forged = Credential {
        sad: sad_changed,
        raw: vec![],
    };
    w.schemas = vec![];
    let none = |_: &str| None;
    let report = verify::credential_with(
        &forged,
        &Held {
            log: &w.log,
            registries: &w.v1,
            states: &w.states,
            credentials: &|_| None,
            schemas: Some(&none),
        },
    );
    assert!(!report.ok);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("is not the digest of the schema")),
        "{:?}",
        report.problems
    );
}

/// The ACDC registry's blinded and bound blinded states, disclosed wrongly: with the wrong
/// blinding factor, the wrong state, the wrong credential or the wrong key event, or a block
/// that no event committed to. Each is refused, and the state the verifier holds does not
/// change. The right block is taken, and only it.
#[test]
fn a_blinded_state_disclosed_wrongly_is_refused() {
    let mut w = Verifier::new();
    let mut issuer = Issuer::new(1, &mut w);
    let holder = Party::new(30, &mut w.log);
    let made = issuer.credential("blinded", None);
    w.held.push(made.clone());
    let bound = (holder.sn, holder.prior.clone());
    let blind = |sn: u128| registry::blind(SALT, sn, Tier::Test).unwrap();

    // Event 1 issues it, event 2 revokes it, both blinded and bound to the holder's inception.
    let issued = Blinded::bound(&blind(1), made.said(), "issued", bound.0, &bound.1).unwrap();
    let issued_at = issuer.blinded(&issued, &mut w);
    let revoked = Blinded::bound(&blind(2), made.said(), "revoked", bound.0, &bound.1).unwrap();
    issuer.blinded(&revoked, &mut w);
    assert_eq!(
        w.states.state(&issuer.rd, made.said()).unwrap(),
        State::Hidden(None)
    );
    // The holder discloses the issuance, and not the revocation.
    w.states.disclose(&issuer.rd, issued.clone()).unwrap();
    let held = w.states.state(&issuer.rd, made.said()).unwrap();
    assert!(
        matches!(&held, State::Hidden(Some(s)) if s.state == "issued" && s.anchored_at == issued_at)
    );
    assert!(!w.report(&made).ok);

    // Each wrong disclosure of event 2, under its digest and under the digest its own fields make.
    let wrong = |u: &str, td: &str, ts: &str, at: Option<(u128, &str)>| {
        let made = match at {
            Some((bn, bd)) => Blinded::bound(u, td, ts, bn, bd).unwrap(),
            None => Blinded::new(u, td, ts).unwrap(),
        };
        let mut claimed = made.clone();
        claimed.d = revoked.d.clone();
        [made, claimed]
    };
    let other = issuer.credential("another", None);
    let cases = [
        // The wrong blinding factor: event 1's, another salt's, none.
        wrong(&blind(1), made.said(), "revoked", Some((0, &bound.1))),
        wrong(
            &registry::blind(b"anothersalt12345", 2, Tier::Test).unwrap(),
            made.said(),
            "revoked",
            Some((0, &bound.1)),
        ),
        wrong("", made.said(), "revoked", Some((0, &bound.1))),
        // The wrong state.
        wrong(&blind(2), made.said(), "issued", Some((0, &bound.1))),
        // The wrong credential.
        wrong(&blind(2), other.said(), "revoked", Some((0, &bound.1))),
        // The wrong key event, or none.
        wrong(&blind(2), made.said(), "revoked", Some((1, &bound.1))),
        wrong(&blind(2), made.said(), "revoked", Some((0, made.said()))),
        wrong(&blind(2), made.said(), "revoked", None),
    ];
    for block in cases.into_iter().flatten() {
        assert!(
            w.states.disclose(&issuer.rd, block.clone()).is_err(),
            "{block:?}"
        );
        assert_eq!(w.states.state(&issuer.rd, made.said()).unwrap(), held);
        let registry = w.states.registry(&issuer.rd).unwrap().unwrap();
        assert!(registry.disclosed(&revoked.d).unwrap().is_none());
    }
    // The block as an attachment, its last character changed: it does not read.
    let mut bytes = revoked.attachment().unwrap().into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    assert!(Blinded::read(&String::from_utf8(bytes).unwrap()).is_err());
    // A salt that is not the issuer's opens nothing.
    assert_eq!(
        w.states
            .disclose_with_salt(
                &issuer.rd,
                b"anothersalt12345",
                Tier::Test,
                &[made.said()],
                &["issued", "revoked"],
                Some((bound.0, &bound.1))
            )
            .unwrap(),
        0
    );
    assert_eq!(w.states.state(&issuer.rd, made.said()).unwrap(), held);

    // The right block is taken, and the credential reads as revoked.
    w.states.disclose(&issuer.rd, revoked).unwrap();
    let report = w.report(&made);
    assert!(!report.ok);
    assert!(matches!(report.status, Status::Revoked { .. }));
}

/// A credential whose issuer is delegated, two levels down from a root, where a delegator up the
/// chain is duplicitous. KERI: "Control authority for the delegated identifier, therefore,
/// requires verification of a given delegated establishment event, which in turn requires
/// verification of the delegating identifier's establishment event", and "An honest validator
/// MUST trust when there is no evidence of duplicity and MUST NOT trust when there is any
/// evidence of duplicity unless and until the duplicity has been reconciled." A fork in a
/// delegator's log is such evidence against the delegate's authority, so the credential does
/// not verify. The report names each duplicitous delegator. keripy 1.3.6 checks no duplicity
/// when it verifies a credential, of the issuer or of a delegator.
#[test]
fn a_duplicitous_delegator_up_the_chain_fails_the_credential() {
    let mut w = Verifier::new();
    let mut root = Party::new(1, &mut w.log);
    let (mut middle, dip) = Party::start(20, Some(&root.pre), &[]);
    root.anchor(&[&dip], &mut w.log);
    middle.accept(&dip, &mut w.log);
    let (mut party, dip) = Party::start(40, Some(&middle.pre), &[]);
    middle.anchor(&[&dip], &mut w.log);
    party.accept(&dip, &mut w.log);
    let mut issuer = Issuer::of(party, &mut w);
    let credential = issuer.issue("delegated", None, &mut w);
    let report = w.report(&credential);
    assert!(report.ok, "{:?}", report.problems);
    assert!(report.duplicitous_delegators.is_empty());

    let held = w.log.clone();
    for (forked, name) in [(&root, "root"), (&middle, "middle")] {
        w.log = held.clone();
        // Two versions of the delegator's next interaction, both signed.
        let one = forked.ixn(vec![]);
        let other = forked.ixn(vec![json!({ "note": name })]);
        assert_eq!(w.log.process(forked.sign(&one)).unwrap(), Outcome::Accepted);
        assert_eq!(
            w.log.process(forked.sign(&other)).unwrap(),
            Outcome::Duplicitous
        );
        let report = w.report(&credential);
        assert!(!report.ok, "{name}");
        assert!(!report.issuer_duplicitous);
        assert_eq!(report.duplicitous_delegators, vec![forked.pre.clone()]);
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains(&forked.pre) && p.contains("a delegator")));
    }
}

// ---- 4.10 Passkey-held keys ----
//
// The browser derives keys from a passkey's secret with `keep.derive`, and a recovery key from a
// recovery code with `recovery.key`. It builds events with `incept`, `rotate` and `interact`, signs
// them with `sign`, and the recovery page signs an exit rotation with `recovery.rotate`. These
// tests call that interface as the browser does.

/// The secret a passkey's PRF output stands in for.
const PASSKEY: &str = "CzBVep_E6Q4zWH2ix-wRNluApcrvFDleg6jN8hc8YYY";
/// A recovery code.
const RECOVERY: &str = "ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM";

fn ask(operation: &str, arguments: Value) -> Value {
    let answer: Value = serde_json::from_str(&call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

fn refusal(operation: &str, arguments: Value) -> String {
    let answer: Value = serde_json::from_str(&call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], false, "{operation} answered {answer}");
    answer["error"].as_str().unwrap().to_string()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

/// A passkey identifier as the browser makes it: its key at rotation 0, and two next keys, the
/// passkey's key at rotation 1 and the recovery key. Gives the inception's answer and the signed
/// message.
fn passkey_identifier() -> (Value, String) {
    let key = ask("keep.derive", json!({ "secret": PASSKEY }));
    let next = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 1 }));
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let inception = ask(
        "incept",
        json!({ "keys": [key["key"]], "next": [next["digest"], recovery["digest"]] }),
    );
    let message = browser_signs(&inception["event"], &key["seed"]);
    (inception, message)
}

/// The browser signs an event with a seed and gives the message.
fn browser_signs(event: &Value, seed: &Value) -> String {
    let signature = ask("sign", json!({ "seed": seed, "text": event }));
    text(
        &ask(
            "message",
            json!({ "event": event, "signatures": [signature["signature"]] }),
        )["message"],
    )
}

/// An interaction the passkey's key at rotation `ridx` signs.
fn passkey_interaction(pre: &Value, sn: u64, prior: &Value, ridx: u64) -> (Value, String) {
    let key = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": ridx }));
    let ixn = ask(
        "interact",
        json!({ "pre": pre, "sn": sn, "prior": prior, "data": [] }),
    );
    let message = browser_signs(&ixn["event"], &key["seed"]);
    (ixn, message)
}

/// The identifiers and refusals `verify` reads in a stream.
fn read(stream: &str) -> Value {
    ask("verify", json!({ "messages": stream }))
}

fn wallet(n: u8) -> String {
    key_digest(&signer(100 + n).public_key())
}

/// A log the service altered before the recovery page signs. `recovery.rotate` reads the log it
/// is given as a validator does, from the inception: a log with an event changed, an event
/// added that the identifier's keys did not sign, or an event left out in the middle is refused,
/// and nothing is signed. The log of another identifier is refused too: its next keys do not
/// hold the recovery key.
///
/// What it cannot see is a log that is valid and old: one with its last events cut off. The
/// rotation it then signs is at the place where the cut began. A validator holding the whole
/// log takes it as recovery where only interactions follow that place (rule A0), and records
/// it as a fork where a rotation does (rule A1). The answer gives the sequence number it signed
/// at, which the person can hold against the log the witnesses give.
#[test]
fn a_log_the_service_altered_is_refused_before_the_recovery_key_signs() {
    let (inception, icp) = passkey_identifier();
    let (ixn1, m1) = passkey_interaction(&inception["pre"], 1, &inception["said"], 0);
    let (ixn2, m2) = passkey_interaction(&inception["pre"], 2, &ixn1["said"], 0);
    let whole = format!("{icp}{m1}{m2}");
    let rotate = |kel: &str| {
        call(
            "recovery.rotate",
            &json!({ "secret": RECOVERY, "kel": kel, "next": [wallet(1)] }).to_string(),
        )
    };
    let refused = |kel: &str| {
        let answer: Value = serde_json::from_str(&rotate(kel)).unwrap();
        assert_eq!(answer["ok"], false, "{answer}");
        text(&answer["error"])
    };

    // An event changed after it was signed: its digest no longer holds.
    let changed = whole.replacen("\"s\":\"1\"", "\"s\":\"2\"", 1);
    assert_ne!(changed, whole);
    refused(&changed);
    // An interaction the service signs with a key of its own.
    let (_, forged) = {
        let ixn = ask(
            "interact",
            json!({ "pre": inception["pre"], "sn": 3, "prior": ixn2["said"], "data": [] }),
        );
        let seed = openkeri::cesr::encode(openkeri::cesr::SEED, &[9; 32]).unwrap();
        (ixn.clone(), browser_signs(&ixn["event"], &json!(seed)))
    };
    let error = refused(&format!("{whole}{forged}"));
    assert!(error.contains("does not verify"), "{error}");
    // An event left out in the middle.
    refused(&format!("{icp}{m2}"));
    // Another identifier's log, whose next keys do not hold this recovery key.
    let other = ask(
        "incept",
        json!({ "keys": [signer(9).public_key()], "next": [commit(10)] }),
    );
    let seed = openkeri::cesr::encode(openkeri::cesr::SEED, &[9; 32]).unwrap();
    let other = browser_signs(&other["event"], &json!(seed));
    let error = refused(&other);
    assert!(error.contains("not one of the next keys"), "{error}");
    // Two identifiers, the person's and the service's, with no 'pre' to say which.
    let error = refused(&format!("{other}{whole}"));
    assert!(error.contains("more than one identifier"), "{error}");

    // The log cut short after the first interaction: the rotation is at 2, and supersedes the
    // interaction at 2 in a validator that holds the whole log.
    let cut: Value = serde_json::from_str(&rotate(&format!("{icp}{m1}"))).unwrap();
    assert_eq!(cut["ok"], true);
    assert_eq!(cut["sn"], 2);
    let mut log = Log::new();
    for message in Message::parse_stream(&whole).unwrap() {
        log.process(message).unwrap();
    }
    let pre = text(&inception["pre"]);
    let exit = Message::parse_stream(&text(&cut["message"]))
        .unwrap()
        .remove(0);
    assert_eq!(log.process(exit).unwrap(), Outcome::Recovered(1));

    // Where a rotation follows the cut, the exit rotation is a fork: recorded, not accepted.
    let next = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 1 }));
    let after = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 2 }));
    let rotation = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 3, "prior": ixn2["said"],
            "keys": [next["key"]], "next": [after["digest"], ask("recovery.key", json!({ "secret": RECOVERY }))["digest"]],
        }),
    );
    let rotated = browser_signs(&rotation["event"], &next["seed"]);
    let mut log = Log::new();
    for message in Message::parse_stream(&format!("{whole}{rotated}")).unwrap() {
        log.process(message).unwrap();
    }
    let exit = Message::parse_stream(&text(&cut["message"]))
        .unwrap()
        .remove(0);
    assert_eq!(log.process(exit).unwrap(), Outcome::Duplicitous);
    let kel = log.kel(&pre).unwrap();
    assert!(kel.is_duplicitous());
    assert_eq!(kel.state().unwrap().sn, 3);
}

/// A rotation that commits to keys the person did not make. The crate signs what it is given:
/// `rotate` writes the next-key digests it is handed, and `sign` signs any text. A validator
/// accepts such a rotation, validly signed, and from then on the other party's key rotates the
/// identifier and the person's own next key does not. The browser is the one that can refuse:
/// before it signs, it compares the event's `n` with the digests `keep.derive` and
/// `recovery.key` give for the person's own secret. This test plays that check through the
/// interface the browser uses.
#[test]
fn a_rotation_committing_to_keys_the_person_did_not_make_is_caught_by_the_browser_check() {
    let (inception, icp) = passkey_identifier();
    let next = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 1 }));
    let own_after = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 2 }));
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let theirs = key_digest(&signer(77).public_key());
    // The service hands the browser a rotation whose next keys are its own.
    let handed = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 1, "prior": inception["said"],
            "keys": [next["key"]], "next": [theirs, recovery["digest"]],
        }),
    );
    // The browser's check: the next keys of the event are the person's own.
    let own_next = |event: &Value| {
        let body: Value = serde_json::from_str(&text(event)).unwrap();
        body["n"] == json!([own_after["digest"], recovery["digest"]])
    };
    assert!(!own_next(&handed["event"]));

    // Signed anyway, it is valid, and the other party holds the identifier.
    let signed_rotation = browser_signs(&handed["event"], &next["seed"]);
    let stream = format!("{icp}{signed_rotation}");
    assert_eq!(read(&stream)["refused"], json!([]));
    assert_eq!(read(&stream)["identifiers"][0]["sn"], 1);
    let take = |key: &Signer, by: &str| {
        let rotation = ask(
            "rotate",
            json!({
                "pre": inception["pre"], "sn": 2, "prior": handed["said"],
                "keys": [key.public_key()], "next": [wallet(2)],
            }),
        );
        let seed = by.to_string();
        let message = browser_signs(&rotation["event"], &json!(seed));
        read(&format!("{stream}{message}"))
    };
    let mine = Signer::from_qb64(&text(&own_after["seed"]), true).unwrap();
    assert_ne!(take(&mine, &text(&own_after["seed"]))["refused"], json!([]));
    let seed77 = openkeri::cesr::encode(openkeri::cesr::SEED, &[77; 32]).unwrap();
    assert_eq!(take(&signer(77), &seed77)["refused"], json!([]));

    // The rotation the browser writes itself passes its check.
    let own = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 1, "prior": inception["said"],
            "keys": [next["key"]], "next": [own_after["digest"], recovery["digest"]],
        }),
    );
    assert!(own_next(&own["event"]));

    // For a recovery key the crate does check: `keep::exit_rotation` and `recovery.rotate`
    // refuse a key the identifier did not commit to (`k22::a_code_the_identifier_did_not_commit_to_is_refused`).
    let error = refusal(
        "recovery.rotate",
        json!({ "secret": PASSKEY, "kel": icp, "next": [wallet(1)] }),
    );
    assert!(error.contains("not one of the next keys"), "{error}");
}

/// A recovery code used twice. On the log after the first exit rotation, the second is refused:
/// the recovery key is now a signing key, no longer committed to, and a key in use cannot
/// rotate. On the old log, from before the first exit, the second exit rotation is signed again
/// at the same place: with the same next keys it is the same event, and adds nothing; with
/// others it is a second rotation at that place, which a validator holding the first records
/// as a fork (rule A1) and never takes in its place.
#[test]
fn a_recovery_code_used_twice_is_refused_or_recorded() {
    let (inception, icp) = passkey_identifier();
    let first = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": icp, "next": [wallet(1)] }),
    );
    assert_eq!(first["outcome"], "accepted");
    let after_first = format!("{icp}{}", text(&first["message"]));

    // On the log as it now is.
    let error = refusal(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": after_first, "next": [wallet(2)] }),
    );
    assert!(error.contains("not one of the next keys"), "{error}");

    // On the old log, with the same next keys: the same event.
    let same = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": icp, "next": [wallet(1)] }),
    );
    assert_eq!(same["said"], first["said"]);
    let mut log = Log::new();
    for message in Message::parse_stream(&after_first).unwrap() {
        log.process(message).unwrap();
    }
    let pre = text(&inception["pre"]);
    let again = Message::parse_stream(&text(&same["message"]))
        .unwrap()
        .remove(0);
    assert_eq!(log.process(again).unwrap(), Outcome::Duplicate);
    assert!(!log.kel(&pre).unwrap().is_duplicitous());

    // On the old log, with other next keys: a fork, held as evidence.
    let other = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": icp, "next": [wallet(2)] }),
    );
    assert_ne!(other["said"], first["said"]);
    let again = Message::parse_stream(&text(&other["message"]))
        .unwrap()
        .remove(0);
    assert_eq!(log.process(again.clone()).unwrap(), Outcome::Duplicitous);
    let kel = log.kel(&pre).unwrap();
    assert_eq!(
        kel.event_at(1).unwrap().unwrap().said(),
        text(&first["said"])
    );
    assert!(kel.is_duplicitous());
    assert_eq!(kel.forks().unwrap()[0].event.said(), text(&other["said"]));
    drop(kel);
    // Once the wallet has rotated on, the same.
    let wallet_rotation = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 2, "prior": first["said"],
            "keys": [signer(101).public_key()], "next": [wallet(3)],
        }),
    );
    let seed = openkeri::cesr::encode(openkeri::cesr::SEED, &[101; 32]).unwrap();
    let moved = browser_signs(&wallet_rotation["event"], &json!(seed));
    let mut log = Log::new();
    for message in Message::parse_stream(&format!("{after_first}{moved}")).unwrap() {
        log.process(message).unwrap();
    }
    assert_eq!(log.process(again).unwrap(), Outcome::Duplicitous);
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 2);
}

/// Each message of `stream`, processed by a new log.
fn log_of(stream: &str) -> Log {
    let mut log = Log::new();
    for message in Message::parse_stream(stream).unwrap() {
        log.process(message).unwrap();
    }
    log
}

/// The exit rotation in an answer of `recovery.rotate`.
fn exit_of(answer: &Value) -> Message {
    Message::parse_stream(&text(&answer["message"]))
        .unwrap()
        .remove(0)
}

/// A passkey key that was taken signs interactions after the last establishment event. The
/// recovery code supersedes them: `recovery.places` gives where the rotation can be and what
/// each place drops, and `recovery.rotate` with `sn` writes the rotation there, its prior digest
/// that of the event before it, and names the interactions it supersedes. KERI, rule A0: "Any
/// rotation event may supersede an interaction event at the same `sn` where that interaction
/// event is not before any other rotation event." A validator that holds the whole log takes the
/// rotation in place of the interactions, which leave its key state. Without `sn` the rotation
/// is at the end of the log, as before, and the interactions stay under it.
#[test]
fn a_recovery_from_an_earlier_place_supersedes_the_taken_keys_interactions() {
    let (inception, icp) = passkey_identifier();
    let (ixn1, m1) = passkey_interaction(&inception["pre"], 1, &inception["said"], 0);
    let (ixn2, m2) = passkey_interaction(&inception["pre"], 2, &ixn1["said"], 0);
    let whole = format!("{icp}{m1}{m2}");
    let pre = text(&inception["pre"]);

    let places = ask("recovery.places", json!({ "kel": whole }));
    assert_eq!(
        (
            &places["pre"],
            &places["from"],
            &places["to"],
            &places["end"]
        ),
        (&inception["pre"], &json!(1), &json!(3), &json!(3))
    );
    assert_eq!(places["fork"], Value::Null);
    let listed: Vec<&Value> = places["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["said"])
        .collect();
    assert_eq!(listed, vec![&ixn1["said"], &ixn2["said"]]);
    assert_eq!(places["events"][0]["seals"], 0);

    let exit = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)], "sn": 1 }),
    );
    assert_eq!(exit["sn"], 1);
    assert_eq!(exit["outcome"], "recovered");
    let superseded: Vec<(&Value, &Value)> = exit["superseded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (&e["sn"], &e["said"]))
        .collect();
    assert_eq!(
        superseded,
        vec![(&json!(1), &ixn1["said"]), (&json!(2), &ixn2["said"])]
    );
    let body: Value = serde_json::from_str(&text(&exit["event"])).unwrap();
    assert_eq!(body["p"], inception["said"]);

    let mut log = log_of(&whole);
    assert_eq!(log.process(exit_of(&exit)).unwrap(), Outcome::Recovered(2));
    let kel = log.kel(&pre).unwrap();
    let state = kel.state().unwrap();
    assert_eq!(
        (state.sn, state.said.as_str()),
        (1, text(&exit["said"]).as_str())
    );
    assert_eq!(state.last_establishment, 1);
    assert!(kel.event_at(2).unwrap().is_none());
    let superseded_events = kel.superseded().unwrap();
    let gone: Vec<&str> = superseded_events.iter().map(|m| m.event.said()).collect();
    assert_eq!(gone, vec![text(&ixn1["said"]), text(&ixn2["said"])]);
    assert!(!kel.is_duplicitous());
    drop(kel);
    reopens(&log);

    // At sequence number 2 it supersedes the second interaction alone.
    let exit = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)], "sn": 2 }),
    );
    assert_eq!(exit["superseded"].as_array().unwrap().len(), 1);
    assert_eq!(
        log_of(&whole).process(exit_of(&exit)).unwrap(),
        Outcome::Recovered(1)
    );

    // Without `sn`, and with `sn` at the end: the rotation follows the interactions, which stay.
    for args in [
        json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)] }),
        json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)], "sn": 3 }),
    ] {
        let exit = ask("recovery.rotate", args);
        assert_eq!(exit["sn"], 3);
        assert_eq!(exit["outcome"], "accepted");
        assert_eq!(exit["superseded"], json!([]));
        let mut log = log_of(&whole);
        assert_eq!(log.process(exit_of(&exit)).unwrap(), Outcome::Accepted);
        assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 3);
    }
}

/// A recovery rotation is refused at or before the last establishment event: there it would
/// supersede a rotation, and rule A0 lets a rotation supersede only "an interaction event ...
/// not before any other rotation event". Past the end of the log it would leave a gap.
#[test]
fn a_recovery_before_the_last_establishment_event_is_refused() {
    let (inception, icp) = passkey_identifier();
    let next = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 1 }));
    let after = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 2 }));
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let rotation = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 1, "prior": inception["said"],
            "keys": [next["key"]], "next": [after["digest"], recovery["digest"]],
        }),
    );
    let rotated = browser_signs(&rotation["event"], &next["seed"]);
    let (_, m2) = passkey_interaction(&inception["pre"], 2, &rotation["said"], 1);
    let whole = format!("{icp}{rotated}{m2}");

    let places = ask("recovery.places", json!({ "kel": whole }));
    assert_eq!((&places["from"], &places["to"]), (&json!(2), &json!(3)));
    for sn in [0, 1] {
        let error = refusal(
            "recovery.rotate",
            json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)], "sn": sn }),
        );
        assert!(error.contains("rule A0"), "{error}");
        assert!(error.contains("is at sequence number 1"), "{error}");
    }
    let error = refusal(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)], "sn": 4 }),
    );
    assert!(error.contains("ends at sequence number 2"), "{error}");
    let exit = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": whole, "next": [wallet(1)], "sn": 2 }),
    );
    assert_eq!(exit["outcome"], "recovered");
}

/// The log handed over holds two versions of an interaction at one sequence number, each signed
/// by the taken key. A rotation at the end would build on the version the log happened to take
/// first, and a validator that took the other would not take it, so `recovery.rotate` refuses
/// it and names the sequence number. A rotation there or earlier supersedes both versions, and
/// every validator takes it, whichever it saw first. Where the two versions are at or before
/// the last establishment event, no rotation can supersede both, and the log is refused.
#[test]
fn a_log_with_two_versions_of_an_event_is_recovered_from_before_them() {
    let (inception, icp) = passkey_identifier();
    let (ixn1, m1) = passkey_interaction(&inception["pre"], 1, &inception["said"], 0);
    let key = ask("keep.derive", json!({ "secret": PASSKEY }));
    let version = |note: &str| {
        let ixn = ask(
            "interact",
            json!({ "pre": inception["pre"], "sn": 2, "prior": ixn1["said"], "data": [{ "note": note }] }),
        );
        browser_signs(&ixn["event"], &key["seed"])
    };
    let (a, b) = (version("a"), version("b"));
    let forked = format!("{icp}{m1}{a}{b}");
    let pre = text(&inception["pre"]);
    assert!(log_of(&forked).kel(&pre).unwrap().is_duplicitous());

    let places = ask("recovery.places", json!({ "kel": forked }));
    assert_eq!(
        (
            &places["from"],
            &places["to"],
            &places["end"],
            &places["fork"]
        ),
        (&json!(1), &json!(2), &json!(3), &json!(2))
    );
    for args in [
        json!({ "secret": RECOVERY, "kel": forked, "next": [wallet(1)] }),
        json!({ "secret": RECOVERY, "kel": forked, "next": [wallet(1)], "sn": 3 }),
    ] {
        let error = refusal("recovery.rotate", args);
        assert!(
            error.contains("two versions of the event at sequence number 2"),
            "{error}"
        );
    }
    for sn in [1, 2] {
        let exit = ask(
            "recovery.rotate",
            json!({ "secret": RECOVERY, "kel": forked, "next": [wallet(1)], "sn": sn }),
        );
        assert_eq!(exit["outcome"], "recovered");
        // Whichever version a validator took first, it takes the rotation.
        for first in [&a, &b] {
            let mut log = log_of(&format!("{icp}{m1}{first}"));
            assert!(matches!(
                log.process(exit_of(&exit)).unwrap(),
                Outcome::Recovered(_)
            ));
            assert_eq!(
                log.kel(&pre).unwrap().state().unwrap().said,
                text(&exit["said"])
            );
        }
    }

    // Two versions at 1, then a rotation at 2 by the passkey's next key: nothing can supersede
    // both versions.
    let (_, other1) = {
        let ixn = ask(
            "interact",
            json!({ "pre": inception["pre"], "sn": 1, "prior": inception["said"], "data": [{ "note": "c" }] }),
        );
        (ixn.clone(), browser_signs(&ixn["event"], &key["seed"]))
    };
    let next = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 1 }));
    let after = ask("keep.derive", json!({ "secret": PASSKEY, "ridx": 2 }));
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let rotation = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 2, "prior": ixn1["said"],
            "keys": [next["key"]], "next": [after["digest"], recovery["digest"]],
        }),
    );
    let rotated = browser_signs(&rotation["event"], &next["seed"]);
    let stream = format!("{icp}{m1}{other1}{rotated}");
    for operation in ["recovery.places", "recovery.rotate"] {
        let error = refusal(
            operation,
            json!({ "secret": RECOVERY, "kel": stream, "next": [wallet(1)] }),
        );
        assert!(
            error.contains("at sequence number 1, at or before"),
            "{error}"
        );
    }
}
