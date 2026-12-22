//! Roadmap row K8: the protocols as state machines. The witness's part and
//! witness agreement, the controller's round-robin spreading of receipts,
//! the delegator's approval, coordination of a multi-signature group, the
//! credential exchange protocol (IPEX) with the rules of contractually
//! protected disclosure, and watchers, jurors and judges.

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::delegation::{self, Policy};
use openkeri::event::{
    incept, interact, receipt, rotate, Event, Format, Inception, Message, Pathed, Rotation,
};
use openkeri::group::{self, Gathering, Proposal};
use openkeri::ipex::{self, Commitment, Envelope, Ipex, Issuance, Step};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::registry;
use openkeri::routed::{self, Checked, Heading};
use openkeri::said::{Kind, Sad};
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::threshold::Threshold;
use openkeri::verify::Held;
use openkeri::watch::{self, Agreement, Juror, Verdict, Watcher};
use openkeri::witness::{self, Answer, Promulgation, Witness, Witnessed};
use serde_json::{json, Value};

const T0: &str = "2026-12-06T10:00:00.000000+00:00";
const NONCE: &str = "0ABrZXJpc3BlY3dvcmtyYXcw";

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

fn map(value: Value) -> Sad {
    value.as_object().unwrap().clone()
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, words: &str) {
    let error = result.unwrap_err();
    assert!(error.0.contains(words), "{error}");
}

/// The terms of an identifier with one key, `signer(base)`, and these witnesses.
fn terms(base: u8, witnesses: &[u8], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses
            .iter()
            .map(|n| witness_key(*n).public_key())
            .collect(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

fn rotation(pre: &str, sn: u128, prior: &str, base: u8, k: u8, tally: u64) -> Rotation {
    Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![signer(base + k).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(base + k + 1).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: tally,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

fn receipt_of(witnessed: Witnessed) -> Message {
    match witnessed {
        Witnessed::Receipt(receipt) => *receipt,
        other => panic!("no receipt: {other:?}"),
    }
}

/// An identifier with one key and no witnesses, and what its controller knows of its log.
struct Party {
    base: u8,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    fn new(base: u8, log: &mut Log) -> Self {
        let icp = incept(&terms(base, &[], 0)).unwrap();
        let party = Self {
            base,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        assert_eq!(
            log.process(signed(icp, &signer(base))).unwrap(),
            Outcome::Accepted
        );
        party
    }

    fn key(&self) -> Signer {
        signer(self.base)
    }

    fn anchor(&mut self, data: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        assert_eq!(
            log.process_local(signed(ixn, &self.key())).unwrap(),
            Outcome::Accepted
        );
        self.sn
    }

    fn sign(&self, event: Event) -> Message {
        signed(event, &self.key())
    }
}

// ---- the witness ----

#[test]
fn a_witness_receipts_the_first_version_it_sees_and_discards_another() {
    refused(Witness::new(signer(1)).map(|_| ()), "cannot rotate");
    let mut w0 = Witness::new(witness_key(0)).unwrap();
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();

    // The controller's signatures come first: an event that is not signed by its keys is refused.
    refused(
        w0.witness(signed(icp.clone(), &signer(9)), Source::Local),
        "does not verify",
    );
    // A remote event is not signed, accepted or passed on.
    assert_eq!(
        w0.witness(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Witnessed::Waits(Escrow::Misfit)
    );
    assert!(w0.log.kel(&pre).is_none());
    // A local one is signed, stored and acknowledged.
    let first = receipt_of(
        w0.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    assert_eq!(first.event.ilk(), "rct");
    assert_eq!(first.event.said(), icp.said());
    assert_eq!(first.witness_signatures.len(), 1);
    assert_eq!(first.witness_signatures[0].index, 0);
    assert_eq!(
        witness::tally(&w0.log, &pre, 0).unwrap().unwrap().receipts,
        1
    );
    // The same event again gets the same receipt.
    let again = receipt_of(
        w0.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    assert_eq!(again, first);

    // Two versions at sequence number 1: the first seen wins, the other is discarded.
    let a = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    let b = interact(&pre, 1, icp.said(), vec![]).unwrap();
    receipt_of(
        w0.witness(signed(a.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    assert_eq!(
        w0.witness(signed(b.clone(), &signer(1)), Source::Local)
            .unwrap(),
        Witnessed::Discarded
    );
    assert_eq!(
        w0.log
            .kel(&pre)
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        a.said()
    );

    // A validator takes the event once receipts meet the tally, and the witness's receipt counts.
    let mut w1 = Witness::new(witness_key(1)).unwrap();
    let second = receipt_of(
        w1.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    let mut validator = Log::new();
    let mut shown = signed(icp.clone(), &signer(1));
    shown.witness_signatures = first.witness_signatures.clone();
    assert_eq!(
        validator.receive(shown, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    assert_eq!(
        validator.receive(second, Source::Remote).unwrap(),
        Outcome::Accepted
    );

    // An event that does not name the witness is held as any validator holds it.
    let other = incept(&terms(21, &[], 0)).unwrap();
    assert_eq!(
        w0.witness(signed(other, &signer(21)), Source::Local)
            .unwrap(),
        Witnessed::NotWitness
    );
}

#[test]
fn a_receipt_that_arrives_before_its_event_is_joined_to_it() {
    // An inception that names one witness under a threshold of one.
    let icp = incept(&terms(1, &[0], 1)).unwrap();
    let pre = icp.pre().to_string();
    let mut w0 = Witness::new(witness_key(0)).unwrap();
    let r0 = receipt_of(
        w0.witness(signed(icp.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );

    let mut validator = Log::new();
    // The witness receipt reaches the validator before the event it receipts: it waits.
    assert_eq!(
        validator.receive(r0, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Receipt)
    );
    assert!(validator.kel(&pre).is_none());

    // The event arrives carrying no receipt of its own. It must gather the receipt that waited
    // for it and, meeting the threshold of one, be taken in — the receipt not left stranded,
    // which before this fix left both waiting until a restart.
    assert_eq!(
        validator
            .receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Accepted
    );
    assert!(validator.kel(&pre).is_some());
    // Nothing is left waiting.
    assert!(validator.escrowed().is_empty());
}

#[test]
fn a_witness_takes_a_rotation_that_supersedes_and_other_witnesses_receipts() {
    let mut w0 = Witness::new(witness_key(0)).unwrap();
    let mut w1 = Witness::new(witness_key(1)).unwrap();
    let icp = incept(&terms(1, &[0, 1], 1)).unwrap();
    let pre = icp.pre().to_string();
    for w in [&mut w0, &mut w1] {
        receipt_of(
            w.witness(signed(icp.clone(), &signer(1)), Source::Local)
                .unwrap(),
        );
    }
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    receipt_of(
        w0.witness(signed(ixn.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );

    // The other witness's receipt of the version held is added; a receipt of another version
    // is discarded.
    let from_w1 = receipt_of(
        w1.witness(signed(ixn.clone(), &signer(1)), Source::Local)
            .unwrap(),
    );
    assert_eq!(w0.receipt(from_w1.clone()).unwrap(), 1);
    assert_eq!(w0.receipt(from_w1).unwrap(), 0);
    assert_eq!(
        witness::tally(&w0.log, &pre, 1).unwrap().unwrap().receipts,
        2
    );
    let variant = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    let mut of_variant = Message::new(receipt(&pre, 1, variant.said()).unwrap(), vec![]);
    of_variant.witness_signatures = vec![witness_key(1).sign_indexed(&variant.raw, 1)];
    refused(w0.receipt(of_variant), "another version");
    assert_eq!(
        witness::tally(&w0.log, &pre, 1).unwrap().unwrap().receipts,
        2
    );
    assert_eq!(
        w0.receipts(&pre, 1)
            .unwrap()
            .unwrap()
            .witness_signatures
            .len(),
        2
    );

    // The exception to first seen: a rotation at the place of an interaction supersedes it.
    let rot = rotate(&rotation(&pre, 1, icp.said(), 1, 1, 1)).unwrap();
    let recovered = receipt_of(
        w0.witness(signed(rot.clone(), &signer(2)), Source::Local)
            .unwrap(),
    );
    assert_eq!(recovered.event.said(), rot.said());
    assert_eq!(
        w0.log
            .kel(&pre)
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        rot.said()
    );
    // The superseded interaction does not come back.
    refused(
        w0.witness(signed(ixn, &signer(1)), Source::Local),
        "supersedes",
    );
}

#[test]
fn the_controller_spreads_receipts_round_robin_in_two_passes() {
    let mut witnesses: Vec<Witness> = (0..3)
        .map(|n| Witness::new(witness_key(n)).unwrap())
        .collect();
    let icp = incept(&terms(1, &[0, 1, 2], 2)).unwrap();
    let pre = icp.pre().to_string();
    let message = signed(icp.clone(), &signer(1));

    // A controller sends its own local events, and no others.
    let mut controller = Log::new();
    refused(
        Promulgation::start(&mut controller, message.clone(), Source::Local).map(|_| ()),
        "does not control",
    );
    controller.own(&pre);
    refused(
        Promulgation::start(&mut controller, message.clone(), Source::Remote).map(|_| ()),
        "remote",
    );
    let mut round = Promulgation::start(&mut controller, message.clone(), Source::Local).unwrap();
    assert!(controller.kel(&pre).is_none());
    assert!(!round.witnessed());

    let mut visits = 0;
    while let Some(visit) = round.next() {
        visits += 1;
        let at = witnesses
            .iter()
            .position(|w| w.pre() == visit.witness)
            .unwrap();
        let answer = match visit.message.event.ilk() {
            "rct" => {
                witnesses[at].receipt(visit.message).unwrap();
                Answer::Taken
            }
            _ => Answer::Receipt(Box::new(receipt_of(
                witnesses[at].witness(visit.message, Source::Local).unwrap(),
            ))),
        };
        round.visited(&mut controller, answer).unwrap();
    }
    // Three visits to gather, two to give the first two witnesses what came after their turn.
    assert_eq!(visits, 5);
    assert!(visits <= 2 * witnesses.len());
    assert!(round.witnessed());
    for w in &witnesses {
        assert_eq!(
            witness::tally(&w.log, &pre, 0).unwrap().unwrap().receipts,
            3
        );
    }
    // The controller's own log took the event once its receipts met the tally.
    assert_eq!(
        witness::tally(&controller, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );
    assert_eq!(round.message().witness_signatures.len(), 3);
    refused(
        round.visited(&mut controller, Answer::Silent),
        "no visit is due",
    );
    refused(round.for_delegator().map(|_| ()), "not delegated");

    // A witness that does not answer on the first pass is sent the event again on the second.
    let mut witnesses: Vec<Witness> = (0..3)
        .map(|n| Witness::new(witness_key(n)).unwrap())
        .collect();
    let mut controller = Log::new();
    controller.own(&pre);
    let mut round = Promulgation::start(&mut controller, message, Source::Local).unwrap();
    let mut visits = 0;
    while let Some(visit) = round.next() {
        visits += 1;
        let at = witnesses
            .iter()
            .position(|w| w.pre() == visit.witness)
            .unwrap();
        let answer = match (visit.message.event.ilk(), at, visits) {
            (_, 1, 2) => Answer::Silent,
            ("rct", _, _) => {
                witnesses[at].receipt(visit.message).unwrap();
                Answer::Taken
            }
            _ => Answer::Receipt(Box::new(receipt_of(
                witnesses[at].witness(visit.message, Source::Local).unwrap(),
            ))),
        };
        round.visited(&mut controller, answer).unwrap();
    }
    assert_eq!(visits, 2 * witnesses.len());
    assert_eq!(
        witness::tally(&witnesses[1].log, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );
    assert_eq!(
        witness::tally(&witnesses[2].log, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );
    // The last to answer gave its receipt after the others' second turn: two passes are the most.
    assert_eq!(
        witness::tally(&witnesses[0].log, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        2
    );
    assert_eq!(
        witness::tally(&controller, &pre, 0)
            .unwrap()
            .unwrap()
            .receipts,
        3
    );

    // A forged answer is refused.
    let mut controller = Log::new();
    controller.own(&pre);
    let mut round = Promulgation::start(
        &mut controller,
        signed(icp.clone(), &signer(1)),
        Source::Local,
    )
    .unwrap();
    let mut forged = Message::new(receipt(&pre, 0, icp.said()).unwrap(), vec![]);
    forged.witness_signatures = vec![witness_key(7).sign_indexed(&icp.raw, 0)];
    refused(
        round.visited(&mut controller, Answer::Receipt(Box::new(forged))),
        "does not verify",
    );
}

#[test]
fn a_tally_can_make_agreement_immune_and_a_validator_may_ask_for_more() {
    // M from (N + F + 1) / 2, rounded up, to N - F.
    assert_eq!(witness::immune(4, 1), Some(3..=3));
    assert_eq!(witness::immune(7, 2), Some(5..=5));
    assert_eq!(witness::immune(6, 1), Some(4..=5));
    assert_eq!(witness::immune(10, 3), Some(7..=7));
    assert_eq!(witness::immune(3, 1), None);
    assert_eq!(witness::immune(0, 0), None);
    // Two agreements of M cannot both form: 2M - N honest-or-not witnesses would be in both,
    // and that is more than F.
    for n in 1..=12u64 {
        for f in 0..n {
            if let Some(range) = witness::immune(n, f) {
                for m in range {
                    assert!(2 * m > n + f && m <= n - f, "n={n} f={f} m={m}");
                }
            }
        }
    }
    // keripy's default.
    let ample: Vec<u64> = (0..=10).map(witness::ample).collect();
    assert_eq!(ample, [0, 1, 2, 3, 3, 4, 4, 5, 6, 6, 7]);

    // A controller's tally of 1 for 3 witnesses lets two versions each find agreement. A
    // validator that asks for 3 takes neither on one receipt.
    let icp = incept(&terms(1, &[0, 1, 2], 1)).unwrap();
    let pre = icp.pre().to_string();
    let mut shown = signed(icp.clone(), &signer(1));
    shown.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];
    let mut validator = Log::new();
    assert_eq!(validator.process(shown).unwrap(), Outcome::Accepted);
    assert!(witness::agreed(&validator, &pre, 0, None).unwrap());
    assert!(!witness::agreed(&validator, &pre, 0, Some(witness::ample(3))).unwrap());
    let mut more = Message::new(receipt(&pre, 0, icp.said()).unwrap(), vec![]);
    more.witness_signatures = vec![
        witness_key(1).sign_indexed(&icp.raw, 1),
        witness_key(2).sign_indexed(&icp.raw, 2),
    ];
    assert_eq!(validator.process(more).unwrap(), Outcome::Receipted(2));
    assert!(witness::agreed(&validator, &pre, 0, Some(3)).unwrap());
    assert!(!witness::agreed(&validator, &pre, 1, None).unwrap());
}

// ---- the delegator ----

#[test]
fn a_delegator_approves_a_local_delegated_event_it_has_verified() {
    let mut log = Log::new();
    let mut delegator = Party::new(1, &mut log);
    log.own(&delegator.pre);
    let dip = incept(&Inception {
        delegator: Some(delegator.pre.clone()),
        ..terms(41, &[0, 1], 2)
    })
    .unwrap();
    let pre = dip.pre().to_string();

    // The delegate sends the event to its witnesses and, with their signatures, to its delegator.
    let mut own = Log::new();
    own.own(&pre);
    let mut round =
        Promulgation::start(&mut own, signed(dip.clone(), &signer(41)), Source::Local).unwrap();
    refused(round.for_delegator().map(|_| ()), "0 of the 2 needed");
    let mut pool: Vec<Witness> = (0..2)
        .map(|n| Witness::new(witness_key(n)).unwrap())
        .collect();
    while let Some(visit) = round.next() {
        let at = pool.iter().position(|w| w.pre() == visit.witness).unwrap();
        let answer = match visit.message.event.ilk() {
            "rct" => {
                pool[at].receipt(visit.message).unwrap();
                Answer::Taken
            }
            _ => Answer::Receipt(Box::new(receipt_of(
                pool[at].witness(visit.message, Source::Local).unwrap(),
            ))),
        };
        round.visited(&mut own, answer).unwrap();
    }
    let sent = round.for_delegator().unwrap();

    // The delegator verifies the delegate's signatures and its witnesses' before approving.
    let bare = signed(dip.clone(), &signer(41));
    refused(
        delegation::approve(&log, &bare, Source::Local, Policy::default()),
        "needs 2 witness receipts",
    );
    let mut forged = sent.clone();
    forged.signatures = vec![signer(9).sign_indexed(&dip.raw, 0)];
    refused(
        delegation::approve(&log, &forged, Source::Local, Policy::default()),
        "does not verify",
    );
    // It approves no remote event, and none delegated by another.
    refused(
        delegation::approve(&log, &sent, Source::Remote, Policy::default()),
        "remote",
    );
    refused(
        delegation::approve(&Log::new(), &sent, Source::Local, Policy::default()),
        "does not control",
    );
    refused(
        delegation::approve(
            &log,
            &signed(incept(&terms(51, &[], 0)).unwrap(), &signer(51)),
            Source::Local,
            Policy::default(),
        ),
        "only a delegated",
    );
    let seal = delegation::approve(&log, &sent, Source::Local, Policy::default()).unwrap();
    assert_eq!(seal, json!({ "i": pre, "s": "0", "d": dip.said() }));
    assert!(delegation::approval(&log, &delegator.pre, &dip)
        .unwrap()
        .is_none());

    // Approval is the seal in the delegator's log. Its receipt tells the others where.
    let at = delegator.anchor(vec![seal], &mut log);
    let told = delegation::approval(&log, &delegator.pre, &dip)
        .unwrap()
        .unwrap();
    assert_eq!(told.seal_source, Some((at, delegator.prior.clone())));
    assert_eq!(log.process_local(sent.clone()).unwrap(), Outcome::Accepted);

    // A rotation that changes the witness pool by its prior tally or more is not approved by
    // default: here two of two witnesses are replaced.
    let moved = rotate(&Rotation {
        delegated: true,
        cuts: vec![witness_key(0).public_key(), witness_key(1).public_key()],
        adds: vec![witness_key(5).public_key(), witness_key(6).public_key()],
        ..rotation(&pre, 1, dip.said(), 41, 1, 2)
    })
    .unwrap();
    let mut moved_message = signed(moved.clone(), &signer(42));
    moved_message.witness_signatures = vec![
        witness_key(5).sign_indexed(&moved.raw, 0),
        witness_key(6).sign_indexed(&moved.raw, 1),
    ];
    refused(
        delegation::approve(&log, &moved_message, Source::Local, Policy::default()),
        "changes 4 witnesses and the pool's prior tally is 2",
    );
    let allowed = Policy {
        any_witness_change: true,
    };
    delegation::approve(&log, &moved_message, Source::Local, allowed).unwrap();
    // One that leaves the pool as it is passes.
    let kept = rotate(&Rotation {
        delegated: true,
        ..rotation(&pre, 1, dip.said(), 41, 1, 2)
    })
    .unwrap();
    let mut kept_message = signed(kept.clone(), &signer(42));
    kept_message.witness_signatures = vec![
        witness_key(0).sign_indexed(&kept.raw, 0),
        witness_key(1).sign_indexed(&kept.raw, 1),
    ];
    delegation::approve(&log, &kept_message, Source::Local, Policy::default()).unwrap();
    // The delegator's own log takes a delegated event from a local source only.
    assert_eq!(
        log.receive(kept_message, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Misfit)
    );
}

// ---- a multi-signature group ----

#[test]
fn a_group_gathers_its_members_signatures_through_exchange_messages() {
    let mut log = Log::new();
    let members: Vec<Party> = [1, 11, 21]
        .iter()
        .map(|b| Party::new(*b, &mut log))
        .collect();
    let ids: Vec<String> = members.iter().map(|m| m.pre.clone()).collect();
    let icp = incept(&Inception {
        keys: members.iter().map(|m| m.key().public_key()).collect(),
        threshold: Threshold::Simple(2),
        next: [2, 12, 22]
            .iter()
            .map(|n| key_digest(&signer(*n).public_key()))
            .collect(),
        next_threshold: Threshold::Simple(2),
        ..terms(1, &[], 0)
    })
    .unwrap();

    // The first member proposes: keripy's route and payload, with the event embedded.
    let mut first = Gathering::new(icp.clone(), &log).unwrap();
    let own = first.sign(&members[0].key()).unwrap();
    assert!(!first.ready());
    fn proposal<'a>(member: &'a Party, ids: &'a [String], icp: &'a Event) -> Proposal<'a> {
        Proposal {
            member: &member.pre,
            dt: T0,
            signing: ids,
            rotating: ids,
            event: icp,
        }
    }
    let exn = group::propose(&proposal(&members[0], &ids, &icp), "", Format::V1).unwrap();
    assert_eq!(exn.ked["r"], "/multisig/icp");
    assert_eq!(
        exn.ked["a"],
        json!({ "gid": icp.pre(), "smids": ids, "rmids": ids })
    );
    assert_eq!(exn.ked["e"]["icp"], Value::Object(icp.ked.clone()));
    assert!(openkeri::said::verify(&map(exn.ked["e"].clone()), &["d"]));
    let (embedded, path) = group::proposed(&exn).unwrap();
    assert_eq!((embedded.said(), path.as_str()), (icp.said(), "-e-icp"));
    let sent = first
        .message(
            exn.clone(),
            members[0].key().sign_indexed(&exn.raw, 0),
            own.clone(),
        )
        .unwrap();
    // The signature on the embedded event is a signature on that part of the message.
    assert_eq!(sent.pathed[0].part(&exn).unwrap(), icp.raw);
    // The message survives the wire.
    let sent = Message::parse_stream(&sent.encode().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!(sent.pathed.len(), 1);

    // The second member takes it, signs the same event, and has enough.
    let mut second = Gathering::new(icp.clone(), &log).unwrap();
    assert!(matches!(
        second.accept(&sent, &log).unwrap(),
        Checked::By(_)
    ));
    assert!(!second.ready());
    let theirs = second.sign(&members[1].key()).unwrap();
    assert_eq!(theirs.index, 1);
    assert!(second.ready());
    let complete = second.complete();
    assert_eq!(complete.signatures.len(), 2);
    assert_eq!(log.process(complete).unwrap(), Outcome::Accepted);

    // What is refused: a sender that is no member, a forged signature on the event, a
    // message for another event, a key that is not the group's.
    let outsider = Party::new(31, &mut log);
    let from_outsider = group::propose(&proposal(&outsider, &ids, &icp), "", Format::V1).unwrap();
    let mut wrong = outsider.sign(from_outsider.clone());
    wrong.pathed.push(Pathed::new("-e-icp"));
    refused(
        Gathering::new(icp.clone(), &Log::new())
            .unwrap()
            .accept(&wrong, &log),
        "not one of the members",
    );
    let third_exn = group::propose(&proposal(&members[2], &ids, &icp), "", Format::V1).unwrap();
    let mut forged = members[2].sign(third_exn.clone());
    let mut part = Pathed::new("-e-icp");
    part.signatures = vec![signer(99).sign_indexed(&icp.raw, 2)];
    forged.pathed.push(part);
    let mut fresh = Gathering::new(icp.clone(), &Log::new()).unwrap();
    refused(fresh.accept(&forged, &log), "does not verify");
    let unsigned = Message::new(third_exn, vec![signer(99).sign_indexed(&icp.raw, 0)]);
    refused(fresh.accept(&unsigned, &log), "does not verify");
    refused(fresh.sign(&signer(99)), "not one of the group's keys");
    assert!(fresh.add(own.clone()).unwrap());
    assert!(!fresh.add(own).unwrap());

    // An interaction is signed by the group's keys as the log holds them; keripy lists only the
    // signing members. Version 2 has no `e`: the event goes among the attributes.
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let mut gathering = Gathering::new(ixn.clone(), &log).unwrap();
    let mine = gathering.sign(&members[2].key()).unwrap();
    let exn = group::propose(
        &Proposal {
            member: &members[2].pre,
            dt: T0,
            signing: &ids,
            rotating: &[],
            event: &ixn,
        },
        &members[0].pre,
        Format::v2(Kind::Json),
    )
    .unwrap();
    assert_eq!(exn.ked["r"], "/multisig/ixn");
    assert!(exn.ked.get("e").is_none());
    assert_eq!(exn.ked["a"]["gid"], icp.pre());
    assert!(exn.ked["a"].get("rmids").is_none());
    assert_eq!(group::proposed(&exn).unwrap().1, "-a-ixn");
    let sent = gathering
        .message(
            exn.clone(),
            members[2].key().sign_indexed(&exn.raw, 0),
            mine,
        )
        .unwrap();
    let mut other = Gathering::new(ixn.clone(), &log).unwrap();
    other.accept(&sent, &log).unwrap();
    other.sign(&members[0].key()).unwrap();
    assert_eq!(log.process(other.complete()).unwrap(), Outcome::Accepted);
    refused(
        Gathering::new(ixn, &Log::new()).map(|_| ()),
        "no event before",
    );
    refused(
        group::propose_other("a", T0, "/ipex/grant", Sad::new(), vec![], "", Format::V1),
        "not a group coordination route",
    );

    // An exchange message the group sends, under `/multisig/exn`: each member's signature on
    // it rides as an endorsement by the group, under its latest establishment event, and the
    // message complete carries the signatures as the group's endorsement.
    let envelope = Envelope {
        from: icp.pre(),
        to: &members[0].pre,
        dt: T0,
        note: "",
        format: Format::V1,
        nonce: "",
    };
    let apply = ipex::apply(
        &envelope,
        json!("EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q"),
        json!({}),
    )
    .unwrap();
    let mut gathering = Gathering::new(apply.clone(), &log).unwrap();
    let mine = gathering.sign(&members[0].key()).unwrap();
    let mut a = Sad::new();
    a.insert("gid".into(), json!(icp.pre()));
    let exn = group::propose_other(
        &members[0].pre,
        T0,
        "/multisig/exn",
        a,
        vec![("exn", Value::Object(apply.ked.clone()))],
        "",
        Format::V1,
    )
    .unwrap();
    assert_eq!(group::proposed(&exn).unwrap().1, "-e-exn");
    let sent = gathering
        .message(
            exn.clone(),
            members[0].key().sign_indexed(&exn.raw, 0),
            mine,
        )
        .unwrap();
    let sent = Message::parse_stream(&sent.encode().unwrap())
        .unwrap()
        .remove(0);
    let endorsed = &sent.pathed[0].endorsements[0];
    assert_eq!(endorsed.pre, icp.pre());
    assert_eq!(endorsed.at, Some((0, icp.said().to_string())));
    assert!(sent.pathed[0].signatures.is_empty());
    let mut other = Gathering::new(apply.clone(), &log).unwrap();
    other.accept(&sent, &log).unwrap();
    assert!(!other.ready());
    other.sign(&members[1].key()).unwrap();
    assert!(other.ready());
    let complete = other.complete();
    assert!(complete.signatures.is_empty());
    assert_eq!(complete.endorsements[0].signatures.len(), 2);
    assert!(matches!(
        routed::authenticate(&complete, &log).unwrap(),
        Checked::By(_)
    ));
    // One whose key is not among the group's is no member.
    let stranger = group::propose_other(
        &outsider.pre,
        T0,
        "/multisig/exn",
        {
            let mut a = Sad::new();
            a.insert("gid".into(), json!(icp.pre()));
            a
        },
        vec![("exn", Value::Object(apply.ked.clone()))],
        "",
        Format::V1,
    )
    .unwrap();
    let mut from_stranger = outsider.sign(stranger);
    from_stranger.pathed.push(Pathed::new("-e-exn"));
    refused(
        Gathering::new(apply.clone(), &log)
            .unwrap()
            .accept(&from_stranger, &log),
        "not one of the members",
    );
    refused(
        Gathering::new(apply, &Log::new()).map(|_| ()),
        "is not held",
    );
}

// ---- IPEX ----

struct Exchange {
    log: Log,
    issuer: Party,
    holder: Party,
    verifier: Party,
    credential: Credential,
}

impl Exchange {
    /// An issuer, a holder and a verifier, and a private credential with rules, issued to the
    /// holder by a seal of its digest in the issuer's log.
    fn new() -> Self {
        let mut log = Log::new();
        let mut issuer = Party::new(1, &mut log);
        let holder = Party::new(11, &mut log);
        let verifier = Party::new(21, &mut log);
        let credential = credential_as(
            &Terms {
                issuer: issuer.pre.clone(),
                schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
                recipient: Some(holder.pre.clone()),
                nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
                dt: T0.into(),
                data: map(json!({ "name": "Sunspot College" })),
                rules: Some(json!({
                    "d": "",
                    "use": { "l": "Not to be passed on without these terms." }
                })),
                ..Terms::default()
            },
            Format::v2(Kind::Json),
        )
        .unwrap();
        issuer.anchor(
            vec![Seal::digest(credential.said()).unwrap().to_json()],
            &mut log,
        );
        Self {
            log,
            issuer,
            holder,
            verifier,
            credential,
        }
    }

    fn envelope<'a>(&self, from: &'a Party, to: &'a Party, format: Format) -> Envelope<'a> {
        Envelope {
            from: &from.pre,
            to: &to.pre,
            dt: T0,
            note: "",
            format,
            nonce: NONCE,
        }
    }
}

#[test]
fn an_exchange_runs_apply_offer_agree_grant_admit() {
    let x = Exchange::new();
    let (h, v) = (&x.holder, &x.verifier);
    let to_holder = x.envelope(v, h, Format::V1);
    let to_verifier = x.envelope(h, v, Format::V1);
    let mut held = Ipex::new();
    let take =
        |event: &Event, by: &Party, held: &mut Ipex| held.accept(&by.sign(event.clone()), &x.log);

    // apply: the disclosee says what it wants. keripy's payload.
    let apply = ipex::apply(
        &to_holder,
        json!(x.credential.schema()),
        json!({ "name": "" }),
    )
    .unwrap();
    assert_eq!(apply.ked["r"], "/ipex/apply");
    assert_eq!(
        apply.ked["a"],
        json!({ "m": "", "s": x.credential.schema(), "a": { "name": "" }, "i": h.pre })
    );
    assert_eq!(apply.ked["p"], "");
    take(&apply, v, &mut held).unwrap();
    assert_eq!(held.step(apply.said()), Some(Step::Apply));

    // offer: the discloser shows the metadata form, which is no point of correlation with the
    // credential, and commits to the schema and the rules.
    let metadata = x.credential.metadata(true).unwrap();
    assert!(metadata.is_metadata());
    assert_ne!(metadata.said(), x.credential.said());
    assert!(ipex::carries_terms(&x.credential, &metadata).unwrap());
    let offer = ipex::offer(&to_verifier, &metadata, Some(&apply)).unwrap();
    assert_eq!(offer.ked["p"], apply.said());
    assert_eq!(offer.ked["e"]["acdc"], Value::Object(metadata.sad.clone()));
    let (shown, path) = ipex::credential(&offer).unwrap();
    assert_eq!((shown.said(), path.as_str()), (metadata.said(), "-e-acdc"));
    take(&offer, h, &mut held).unwrap();
    assert!(held.is_answered(apply.said()));

    // agree: the disclosee's signature on a message that holds the offer's digest.
    let agree = ipex::agree(&to_holder, &offer).unwrap();
    assert_eq!(agree.ked["a"], json!({ "m": "" }));
    take(&agree, v, &mut held).unwrap();

    // grant: the credential itself, which must be the one offered.
    let grant = ipex::grant(
        &to_verifier,
        &x.credential,
        &Issuance::default(),
        Some(&agree),
    )
    .unwrap();
    assert_eq!(grant.ked["a"], json!({ "m": "", "i": v.pre }));
    take(&grant, h, &mut held).unwrap();
    // Proof of issuance: the granted credential verifies against the issuer's log.
    let v1 = tel::Registries::new();
    let states = registry::Registries::new();
    let none = |_: &str| None;
    let report = held
        .verify(
            grant.said(),
            &Held {
                log: &x.log,
                registries: &v1,
                states: &states,
                credentials: &none,
                schemas: None,
            },
        )
        .unwrap();
    assert!(report.ok, "{:?}", report.problems);
    assert_eq!(report.issuer, x.issuer.pre);

    // admit: the disclosee confirms the grant.
    let admit = ipex::admit(&to_holder, &grant).unwrap();
    take(&admit, v, &mut held).unwrap();
    let routes: Vec<&str> = held
        .thread(admit.said())
        .iter()
        .map(|e| e.ked["r"].as_str().unwrap())
        .collect();
    assert_eq!(
        routes,
        [
            "/ipex/apply",
            "/ipex/offer",
            "/ipex/agree",
            "/ipex/grant",
            "/ipex/admit"
        ]
    );

    // A message is answered once, and nothing answers an admit.
    let again = ipex::admit(
        &Envelope {
            note: "again",
            ..to_holder
        },
        &grant,
    )
    .unwrap();
    refused(take(&again, v, &mut held), "already answered");
    refused(ipex::spurn(&to_verifier, &admit), "does not answer");
    ipex_reopens(held, &x.log, admit.said());
}

/// keripy 1.3.6 sends a grant with `rp` empty and names the party it goes to in the grant's
/// attributes only (`a.i`; `protocoling.ipexGrantExn` and `exchanging.exchange`). The admit
/// must still come from that party.
#[test]
fn a_grant_carries_attributes_of_the_disclosers_besides_keripys() {
    let x = Exchange::new();
    let to_holder = x.envelope(&x.issuer, &x.holder, Format::V1);
    let mut extra = Sad::new();
    extra.insert("salt".into(), json!("1AAHsealed"));
    let grant =
        ipex::grant_with(&to_holder, &x.credential, &Issuance::default(), None, extra).unwrap();
    assert_eq!(
        grant.ked["a"],
        json!({ "m": "", "i": x.holder.pre, "salt": "1AAHsealed" })
    );
    let mut held = Ipex::new();
    held.accept(&x.issuer.sign(grant.clone()), &x.log).unwrap();
    assert_eq!(held.step(grant.said()), Some(Step::Grant));
    let mut keripys = Sad::new();
    keripys.insert("i".into(), json!(x.verifier.pre));
    refused(
        ipex::grant_with(
            &to_holder,
            &x.credential,
            &Issuance::default(),
            None,
            keripys,
        ),
        "is keripy's",
    );
}

#[test]
fn an_admit_answers_the_party_a_grant_names_in_its_attributes() {
    let x = Exchange::new();
    let (i, h, v) = (&x.issuer, &x.holder, &x.verifier);
    let mut held = Ipex::new();
    let ours = ipex::grant(
        &x.envelope(h, v, Format::V1),
        &x.credential,
        &Issuance::default(),
        None,
    )
    .unwrap();
    let mut ked = ours.ked.clone();
    ked.insert("rp".into(), json!(""));
    let grant = Event::from_sad(openkeri::said::saidify(&ked, &["d"]).unwrap()).unwrap();
    assert_eq!(grant.ked["a"]["i"], v.pre);
    assert_ne!(grant.said(), ours.said());
    held.accept(&h.sign(grant.clone()), &x.log).unwrap();

    let elsewhere = ipex::admit(&x.envelope(i, h, Format::V1), &grant).unwrap();
    refused(
        held.accept(&i.sign(elsewhere), &x.log),
        "does not answer the party",
    );
    let admit = ipex::admit(&x.envelope(v, h, Format::V1), &grant).unwrap();
    assert!(matches!(
        held.accept(&v.sign(admit), &x.log).unwrap(),
        Checked::By(_)
    ));
    assert!(held.is_answered(grant.said()));
}

#[test]
fn an_exchange_holds_each_message_to_its_place() {
    let mut x = Exchange::new();
    let third = Party::new(31, &mut x.log);
    let (h, v) = (&x.holder, &x.verifier);
    let to_holder = x.envelope(v, h, Format::V1);
    let to_verifier = x.envelope(h, v, Format::V1);
    let take =
        |event: &Event, by: &Party, held: &mut Ipex| held.accept(&by.sign(event.clone()), &x.log);
    let raw = |from: &Party, to: &Party, route: &str, prior: &str, e: Vec<(&str, Value)>| {
        routed::exchange_with(
            Heading {
                sender: &from.pre,
                dt: T0,
                route,
            },
            &to.pre,
            Some(("", prior)),
            Sad::new(),
            map(json!({ "m": "" })),
            routed::embed(e).unwrap(),
            Format::V1,
        )
        .unwrap()
    };

    // Which messages may start, and which answer which.
    assert!(Step::Apply.may_start() && Step::Offer.may_start() && Step::Grant.may_start());
    assert!(!Step::Agree.may_start() && !Step::Admit.may_start() && !Step::Spurn.may_start());
    assert_eq!(Step::Spurn.answers().len(), 4);
    assert_eq!(Step::Offer.from_discloser(), Some(true));
    assert_eq!(Step::Admit.from_discloser(), Some(false));
    assert_eq!(Step::of_route("/ipex/grant"), Some(Step::Grant));

    let mut held = Ipex::new();
    refused(
        take(&raw(v, h, "/ipex/agree", "", vec![]), v, &mut held),
        "never starts",
    );
    refused(
        take(&raw(v, h, "/ipex/present", "", vec![]), v, &mut held),
        "not an IPEX route",
    );
    let apply = ipex::apply(&to_holder, json!(x.credential.schema()), json!([])).unwrap();
    // A message that is not signed by its sender is dropped.
    refused(take(&apply, h, &mut held), "does not verify");
    take(&apply, v, &mut held).unwrap();
    refused(ipex::agree(&to_holder, &apply), "does not answer");
    refused(
        take(
            &raw(h, v, "/ipex/grant", apply.said(), vec![]),
            h,
            &mut held,
        ),
        "does not answer '/ipex/apply'",
    );
    refused(
        take(
            &raw(
                h,
                v,
                "/ipex/offer",
                "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
                vec![],
            ),
            h,
            &mut held,
        ),
        "is not held",
    );
    // Only the party the apply was sent to answers it.
    let metadata = x.credential.metadata(true).unwrap();
    let acdc = Value::Object(metadata.sad.clone());
    refused(
        take(
            &raw(
                &third,
                v,
                "/ipex/offer",
                apply.said(),
                vec![("acdc", acdc.clone())],
            ),
            &third,
            &mut held,
        ),
        "does not answer the party",
    );
    // A metadata credential is presented with the discloser's commitments only.
    refused(
        take(
            &raw(
                h,
                v,
                "/ipex/offer",
                apply.said(),
                vec![("acdc", acdc.clone()), ("anc", json!({ "d": "" }))],
            ),
            h,
            &mut held,
        ),
        "discloser's commitments only",
    );
    let offer = ipex::offer(&to_verifier, &metadata, Some(&apply)).unwrap();
    let mut with_issuer = h.sign(offer.clone());
    let mut part = Pathed::new("-e-acdc");
    part.signatures = vec![x.issuer.key().sign_indexed(&offer.raw, 0)];
    with_issuer.pathed.push(part);
    refused(held.accept(&with_issuer, &x.log), "another's signature");
    take(&offer, h, &mut held).unwrap();

    // A grant carries the credential that was offered, under the rules that were offered.
    let agree = ipex::agree(&to_holder, &offer).unwrap();
    take(&agree, v, &mut held).unwrap();
    let other = credential_as(
        &Terms {
            issuer: x.issuer.pre.clone(),
            schema: x.credential.schema().into(),
            nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdi".into()),
            dt: T0.into(),
            data: map(json!({ "name": "Another College" })),
            ..Terms::default()
        },
        Format::v2(Kind::Json),
    )
    .unwrap();
    assert!(!ipex::fulfils(&metadata, &other).unwrap());
    assert!(!ipex::carries_terms(&x.credential, &other).unwrap());
    let swapped = ipex::grant(&to_verifier, &other, &Issuance::default(), Some(&agree)).unwrap();
    refused(take(&swapped, h, &mut held), "not the one offered");
    // A spurn ends the exchange: it answers the agree, and nothing answers a spurn.
    let spurn = ipex::spurn(&to_verifier, &agree).unwrap();
    take(&spurn, h, &mut held).unwrap();
    assert_eq!(held.step(spurn.said()), Some(Step::Spurn));
    let late = ipex::grant(
        &to_verifier,
        &x.credential,
        &Issuance::default(),
        Some(&agree),
    )
    .unwrap();
    refused(take(&late, h, &mut held), "already answered");
    refused(ipex::admit(&to_holder, &spurn), "does not answer");

    // A grant may start an exchange, and may carry the events that prove issuance.
    let anc = x
        .log
        .kel(&x.issuer.pre)
        .unwrap()
        .event_at(1)
        .unwrap()
        .unwrap()
        .into_owned();
    let direct = ipex::grant(
        &to_verifier,
        &x.credential,
        &Issuance {
            iss: None,
            anc: Some(anc.ked.clone()),
        },
        None,
    )
    .unwrap();
    take(&direct, h, &mut held).unwrap();
    assert_eq!(ipex::issuance(&direct).anc.unwrap(), anc.ked);
    assert!(ipex::issuance(&direct).iss.is_none());
}

#[test]
fn version_2_opens_an_exchange_with_an_exchange_inception() {
    let x = Exchange::new();
    let (h, v) = (&x.holder, &x.verifier);
    let format = Format::v2(Kind::Json);
    let to_holder = x.envelope(v, h, format);
    let to_verifier = x.envelope(h, v, format);
    let mut held = Ipex::new();

    let apply = ipex::apply(&to_holder, json!(x.credential.schema()), json!(["name"])).unwrap();
    assert_eq!(apply.ilk(), "xip");
    assert_eq!(apply.ked["r"], "/ipex/apply");
    held.accept(&v.sign(apply.clone()), &x.log).unwrap();
    let metadata = x.credential.metadata(false).unwrap();
    let offer = ipex::offer(&to_verifier, &metadata, Some(&apply)).unwrap();
    assert_eq!(offer.ilk(), "exn");
    assert_eq!(offer.ked["x"], apply.said());
    assert_eq!(offer.ked["p"], apply.said());
    // No `e` in version 2: the credential is among the attributes.
    assert_eq!(ipex::credential(&offer).unwrap().1, "-a-acdc");
    held.accept(&h.sign(offer.clone()), &x.log).unwrap();
    let agree = ipex::agree(&to_holder, &offer).unwrap();
    assert_eq!(agree.ked["x"], apply.said());
    held.accept(&v.sign(agree.clone()), &x.log).unwrap();
    let grant = ipex::grant(
        &to_verifier,
        &x.credential,
        &Issuance::default(),
        Some(&agree),
    )
    .unwrap();
    held.accept(&h.sign(grant.clone()), &x.log).unwrap();
    let admit = ipex::admit(&to_holder, &grant).unwrap();
    held.accept(&v.sign(admit.clone()), &x.log).unwrap();
    assert_eq!(held.thread(admit.said()).len(), 5);
    // The native form carries the same messages.
    let native = ipex::agree(&x.envelope(v, h, Format::v2(Kind::Cesr)), &offer).unwrap();
    assert_eq!(native.ked["p"], offer.said());
}

#[test]
fn commitments_and_contingent_disclosure_are_checked() {
    let mut x = Exchange::new();
    let block =
        openkeri::said::saidify(&map(json!({ "d": "", "terms": "as agreed" })), &["d"]).unwrap();
    let said = block["d"].as_str().unwrap().to_string();
    let v = x.verifier.pre.clone();

    // A commitment through a digest: the digest is checked against the data first, then the
    // signature or the seal on the digest.
    let signature = x.verifier.key().sign_indexed(said.as_bytes(), 0);
    let signatures = [signature];
    assert_eq!(
        ipex::committed(&block, &v, Commitment::Signed(&signatures), &x.log).unwrap(),
        0
    );
    let mut changed = block.clone();
    changed.insert("terms".into(), json!("as altered"));
    refused(
        ipex::committed(&changed, &v, Commitment::Signed(&signatures), &x.log),
        "does not hold its own digest",
    );
    let forged = [x.holder.key().sign_indexed(said.as_bytes(), 0)];
    refused(
        ipex::committed(&block, &v, Commitment::Signed(&forged), &x.log),
        "do not verify",
    );
    refused(
        ipex::committed(&block, &v, Commitment::Sealed, &x.log),
        "holds no seal",
    );
    let at = x
        .verifier
        .anchor(vec![Seal::digest(&said).unwrap().to_json()], &mut x.log);
    assert_eq!(
        ipex::committed(&block, &v, Commitment::Sealed, &x.log).unwrap(),
        at
    );
    // The issuer's one seal commits to every form of the credential; a discloser may sign or
    // seal a form as well.
    for form in [x.credential.clone(), x.credential.compact().unwrap()] {
        assert_eq!(
            ipex::committed_credential(&form, &x.issuer.pre, Commitment::Sealed, &x.log).unwrap(),
            1
        );
    }
    let metadata = x.credential.metadata(true).unwrap();
    refused(
        ipex::committed_credential(&metadata, &x.issuer.pre, Commitment::Sealed, &x.log),
        "holds no seal",
    );
    let by_holder = [x.holder.key().sign_indexed(metadata.said().as_bytes(), 0)];
    ipex::committed_credential(
        &metadata,
        &x.holder.pre,
        Commitment::Signed(&by_holder),
        &x.log,
    )
    .unwrap();

    // A contingent disclosure is owed once its condition is met, until the responsible party
    // grants what the rule committed to.
    let mut held = Ipex::new();
    held.oblige(x.credential.said(), &x.holder.pre, &v);
    assert!(held.outstanding().is_empty());
    assert!(!held.condition_met("EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q"));
    assert!(held.condition_met(x.credential.said()));
    assert_eq!(held.outstanding().len(), 1);
    let to_verifier = x.envelope(&x.holder, &x.verifier, Format::V1);
    // A grant by another party does not discharge it.
    let by_issuer = ipex::grant(
        &x.envelope(&x.issuer, &x.verifier, Format::V1),
        &x.credential,
        &Issuance::default(),
        None,
    )
    .unwrap();
    held.accept(&x.issuer.sign(by_issuer), &x.log).unwrap();
    assert_eq!(held.outstanding().len(), 1);
    let grant = ipex::grant(&to_verifier, &x.credential, &Issuance::default(), None).unwrap();
    held.accept(&x.holder.sign(grant.clone()), &x.log).unwrap();
    assert!(held.outstanding().is_empty());
    assert_eq!(
        held.contingent()[0].fulfilled.as_deref(),
        Some(grant.said())
    );
    ipex_reopens(held, &x.log, grant.said());
}

/// Writes the exchanges to a store and opens them again against the log: the same thread up
/// to `said`, each message at the same step, and the same contingent disclosures. Without the
/// log the stored messages do not verify, and the store does not open.
fn ipex_reopens(held: Ipex, log: &Log, said: &str) {
    use openkeri::store::{Memory, Stored};
    let thread: Vec<Event> = held.thread(said).into_iter().cloned().collect();
    let steps: Vec<_> = thread.iter().map(|e| held.step(e.said())).collect();
    let owed = held.contingent().to_vec();
    assert!(!thread.is_empty());
    let (_, store) = Stored::new(held, Memory::new()).unwrap().into_parts();
    let again = Ipex::open(&store, log).unwrap();
    assert_eq!(
        again.thread(said).into_iter().cloned().collect::<Vec<_>>(),
        thread
    );
    assert_eq!(
        thread
            .iter()
            .map(|e| again.step(e.said()))
            .collect::<Vec<_>>(),
        steps
    );
    assert_eq!(again.contingent(), owed);
    assert!(Ipex::open(&store, &Log::new()).is_err());
}

// ---- watchers, jurors and judges ----

#[test]
fn watchers_compare_what_they_were_shown_and_a_judge_weighs_a_jurors_evidence() {
    // A controller whose tally is 1 of 3 witnesses can show two versions of an event, each
    // with a receipt.
    let icp = incept(&terms(1, &[0, 1, 2], 1)).unwrap();
    let pre = icp.pre().to_string();
    let mut inception = signed(icp.clone(), &signer(1));
    inception.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];
    let version = |data: Vec<Value>, by: u8| {
        let ixn = interact(&pre, 1, icp.said(), data).unwrap();
        let mut message = signed(ixn.clone(), &signer(1));
        message.witness_signatures = vec![witness_key(by).sign_indexed(&ixn.raw, by as u32)];
        message
    };
    let a = version(vec![], 0);
    let b = version(vec![json!({ "d": icp.said() })], 1);

    let mut watchers = [Watcher::new(), Watcher::new(), Watcher::new()];
    assert_eq!(
        watch::poll(&[&watchers[0]], &pre, 1).unwrap(),
        Agreement::Unknown
    );
    for w in &mut watchers {
        assert_eq!(w.see(inception.clone()).unwrap(), Outcome::Accepted);
    }
    let pool = |w: &[Watcher; 3]| watch::poll(&[&w[0], &w[1], &w[2]], &pre, 2).unwrap();
    assert_eq!(
        pool(&watchers),
        Agreement::Agreed {
            sn: 0,
            said: icp.said().into()
        }
    );
    assert_eq!(
        watch::poll(&[&watchers[0]], &pre, 2).unwrap(),
        Agreement::Short { have: 1, need: 2 }
    );
    assert_eq!(
        watchers[0]
            .state(&pre, T0)
            .unwrap()
            .unwrap()
            .to_sad()
            .unwrap()["s"],
        "0"
    );
    // One watcher is ahead: no contradiction.
    watchers[0].see(a.clone()).unwrap();
    assert_eq!(pool(&watchers), Agreement::Lagging { least: 0, most: 1 });
    // Another was shown the other version: the watchers conflict, though neither saw a fork.
    watchers[1].see(b.clone()).unwrap();
    assert_eq!(pool(&watchers), Agreement::Conflict { sn: 1 });
    assert!(!watchers[0].log.kel(&pre).unwrap().is_duplicitous());

    // A juror beside a watcher that then sees both keeps the pair as evidence.
    let mut juror = Juror::new();
    assert_eq!(juror.examine(&watchers[0].log).unwrap(), 0);
    assert_eq!(watchers[0].see(b.clone()).unwrap(), Outcome::Duplicitous);
    assert_eq!(juror.examine(&watchers[0].log).unwrap(), 1);
    assert_eq!(juror.examine(&watchers[0].log).unwrap(), 0);
    let evidence = juror.evidence(&pre).unwrap()[0].clone();
    assert_eq!(evidence.sn, 1);
    assert_eq!(evidence.held.event.said(), a.event.said());
    assert_eq!(evidence.other.event.said(), b.event.said());
    // It keeps receipts of the other version too, where they verify.
    let other = &b.event;
    let mut late = Message::new(receipt(&pre, 1, other.said()).unwrap(), vec![]);
    late.witness_signatures = vec![witness_key(2).sign_indexed(&other.raw, 2)];
    assert_eq!(juror.receipt(&late, &watchers[0].log).unwrap(), 1);
    assert_eq!(juror.receipt(&late, &watchers[0].log).unwrap(), 0);
    let mut forged = late.clone();
    forged.witness_signatures = vec![witness_key(9).sign_indexed(&other.raw, 2)];
    refused(juror.receipt(&forged, &watchers[0].log), "does not verify");
    let unknown = Message::new(receipt(&pre, 1, icp.said()).unwrap(), vec![]);
    refused(
        juror.receipt(&unknown, &watchers[0].log),
        "holds no duplicitous event",
    );
    assert_eq!(
        juror.evidence(&pre).unwrap()[0]
            .other
            .witness_signatures
            .len(),
        2
    );

    // A judge that holds only the inception checks the evidence for itself.
    let mut second = Juror::new();
    second.take(evidence.clone()).unwrap();
    let given = second.evidence(&pre).unwrap()[0].clone();
    assert_eq!(
        watch::judge(&watchers[2].log, &given),
        Verdict::Duplicitous { sn: 1 }
    );
    // The judge's own logs are not changed by weighing.
    assert!(watchers[2]
        .log
        .kel(&pre)
        .unwrap()
        .event_at(1)
        .unwrap()
        .is_none());
    // Evidence that does not prove itself is not taken on the juror's word.
    let mut unsigned = given.clone();
    unsigned.other.signatures.clear();
    assert!(matches!(
        watch::judge(&watchers[2].log, &unsigned),
        Verdict::Unproven(_)
    ));
    let mut same = given.clone();
    same.other = same.held.clone();
    assert!(matches!(
        watch::judge(&watchers[2].log, &same),
        Verdict::Unproven(_)
    ));
    assert!(matches!(
        watch::judge(&Log::new(), &given),
        Verdict::Unproven(_)
    ));

    // Watchers that sign run the same agreement among themselves: each receipts the version
    // it saw first, they exchange receipts, and a validator counts its own pool.
    refused(Watcher::with_key(signer(1)).map(|_| ()), "cannot rotate");
    refused(Watcher::new().receipt(&pre, 0).map(|_| ()), "no key");
    let mut signing: Vec<Watcher> = (10..13)
        .map(|n| Watcher::with_key(witness_key(n)).unwrap())
        .collect();
    let pool: Vec<String> = signing.iter().map(|w| w.pre().unwrap()).collect();
    refused(signing[0].receipt(&pre, 0).map(|_| ()), "holds no event");
    for (w, shown) in signing.iter_mut().zip([&a, &a, &b]) {
        w.see(inception.clone()).unwrap();
        w.see(shown.clone()).unwrap();
    }
    let receipts: Vec<Message> = signing
        .iter_mut()
        .map(|w| w.receipt(&pre, 1).unwrap())
        .collect();
    assert_eq!(watch::tally(&signing[0].log, &pre, 1, &pool).unwrap(), 1);
    assert_eq!(
        signing[0].see(receipts[1].clone()).unwrap(),
        Outcome::Receipted(1)
    );
    // The third watcher's receipt is of the other version: it does not count for this one.
    assert_eq!(
        signing[0].see(receipts[2].clone()).unwrap(),
        Outcome::Escrowed(Escrow::Receipt)
    );
    assert_eq!(watch::tally(&signing[0].log, &pre, 1, &pool).unwrap(), 2);
    assert_eq!(
        watch::tally(&signing[0].log, &pre, 1, &pool[2..]).unwrap(),
        0
    );
    assert!(witness::immune(3, 0).unwrap().contains(&2));

    // A rotation that supersedes is recovery, not duplicity: a juror finds nothing in it.
    let mut log = Log::new();
    let plain = incept(&terms(61, &[], 0)).unwrap();
    log.process(signed(plain.clone(), &signer(61))).unwrap();
    let ixn = interact(plain.pre(), 1, plain.said(), vec![]).unwrap();
    log.process(signed(ixn, &signer(61))).unwrap();
    let rot = rotate(&rotation(plain.pre(), 1, plain.said(), 61, 1, 0)).unwrap();
    assert_eq!(
        log.process(signed(rot, &signer(62))).unwrap(),
        Outcome::Recovered(1)
    );
    assert_eq!(Juror::new().examine(&log).unwrap(), 0);
    assert_eq!(log.kel(plain.pre()).unwrap().superseded().unwrap().len(), 1);

    // A juror's evidence, stored and opened again, is the same evidence.
    use openkeri::store::{Memory, Stored};
    let found: Vec<_> = juror.evidence(&pre).unwrap();
    assert!(!found.is_empty());
    let (_, store) = Stored::new(juror, Memory::new()).unwrap().into_parts();
    let again = Juror::open(&store).unwrap();
    assert_eq!(again.evidence(&pre).unwrap(), found);
}

// keep the unused-import lint honest about what the row's surface is
#[test]
fn the_group_routes_are_keripys() {
    assert_eq!(group::ROUTES.len(), 8);
    assert!(group::ROUTES.iter().all(|r| r.starts_with("/multisig/")));
    let _: Option<IndexedSignature> = None;
}

/// A version 1 credential carries its expanded rule section by the section's own `d`, so a grant
/// of one answers an agree to its offer.
#[test]
fn a_version_1_credential_carries_its_rules() {
    let made = credential_as(
        &Terms {
            issuer: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".into(),
            schema: "EBdXt3gIXOf2BBWNHdSXCJnFJL5OuQPyM5K0neuniccM".into(),
            dt: "2026-12-13T00:00:00.000000+00:00".into(),
            data: serde_json::from_value(serde_json::json!({ "name": "A College" })).unwrap(),
            rules: Some(serde_json::json!({ "d": "", "usage": { "l": "Use it only to decide." } })),
            ..Terms::default()
        },
        Format::V1,
    )
    .unwrap();
    assert!(made.sad.get("r").is_some_and(|r| r.is_object()));
    assert!(ipex::carries_terms(&made, &made).unwrap());
}
