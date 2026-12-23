//! The crate's own rules, each with the failure it exists to catch: a key
//! that was not committed to, too few witness receipts, a fork, recovery by
//! rotation, an abandoned identifier, and a credential that is not issued,
//! is revoked, or hangs from one that is. Below them, a test for each rule
//! of a log the README lists, matched to its rule in `tests/RULES.md`.

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::event::{
    incept, interact, receipt, rotate, seal, Event, Inception, Message, Rotation,
};
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::tel::{self, Registries, Status};
use openkeri::threshold::Threshold;
use openkeri::verify;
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

/// A rotation of a one-key identifier to `key`, committing to `next`.
fn rotation(
    pre: &str,
    sn: u128,
    prior: &str,
    key: &Signer,
    next: &Signer,
    data: Vec<Value>,
) -> Event {
    rotate(&Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![key.public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&next.public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data,
        delegated: false,
        config: vec![],
    })
    .unwrap()
}

/// An identifier with key 1 and next key 2, in a new log.
fn started() -> (Log, Event) {
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    let mut log = Log::new();
    assert_eq!(
        log.process(signed(icp.clone(), &signer(1))).unwrap(),
        Outcome::Accepted
    );
    (log, icp)
}

#[test]
fn a_rotation_to_a_key_that_was_not_committed_to_is_refused() {
    let (mut log, icp) = started();
    let stolen = rotation(icp.pre(), 1, icp.said(), &signer(9), &signer(3), vec![]);
    let refused = log.process(signed(stolen, &signer(9))).unwrap_err();
    assert!(refused.0.contains("committed"), "{refused}");
    // The current key cannot rotate either: only the committed next key can.
    let by_current = rotation(icp.pre(), 1, icp.said(), &signer(1), &signer(3), vec![]);
    assert!(log.process(signed(by_current, &signer(1))).is_err());
    let good = rotation(icp.pre(), 1, icp.said(), &signer(2), &signer(3), vec![]);
    assert_eq!(
        log.process(signed(good, &signer(2))).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn after_a_rotation_the_old_key_signs_nothing() {
    let (mut log, icp) = started();
    let rot = rotation(icp.pre(), 1, icp.said(), &signer(2), &signer(3), vec![]);
    log.process(signed(rot.clone(), &signer(2))).unwrap();
    let by_old = interact(icp.pre(), 2, rot.said(), vec![]).unwrap();
    let refused = log.process(signed(by_old.clone(), &signer(1))).unwrap_err();
    assert!(refused.0.contains("does not verify"), "{refused}");
    assert_eq!(
        log.process(signed(by_old, &signer(2))).unwrap(),
        Outcome::Accepted
    );

    // A signature is judged by the keys current at a point in the log.
    let kel = &*log.kel(icp.pre()).unwrap();
    let old = [signer(1).sign_indexed(b"a statement", 0)];
    assert!(verify::signed_at(kel, 0, b"a statement", &old).unwrap());
    assert!(!verify::signed_at(kel, 1, b"a statement", &old).unwrap());
    assert!(verify::signed_at(
        kel,
        2,
        b"a statement",
        &[signer(2).sign_indexed(b"a statement", 0)]
    )
    .unwrap());
}

#[test]
fn an_event_needs_receipts_from_enough_of_its_witnesses() {
    let witnesses: Vec<String> = (1..=3).map(|n| witness(n).public_key()).collect();
    let terms = Inception {
        witnesses: witnesses.clone(),
        witness_threshold: 2,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    };
    let icp = incept(&terms).unwrap();
    let receipt = |n: u8| IndexedSignature::both(n as u32 - 1, witness(n).sign(&icp.raw));

    let mut one = signed(icp.clone(), &signer(1));
    one.witness_signatures = vec![receipt(1)];
    let refused = Log::new().process(one).unwrap_err();
    assert!(
        refused.0.contains("needs 2 witness receipts and has 1"),
        "{refused}"
    );

    // The same witness twice is one receipt.
    let mut twice = signed(icp.clone(), &signer(1));
    twice.witness_signatures = vec![receipt(1), receipt(1)];
    assert!(Log::new().process(twice).is_err());

    // A receipt by a key that is not the witness at that place does not verify.
    let mut wrong = signed(icp.clone(), &signer(1));
    wrong.witness_signatures = vec![
        receipt(1),
        IndexedSignature::both(1, witness(3).sign(&icp.raw)),
    ];
    assert!(Log::new().process(wrong).is_err());

    // Two receipts, one indexed and one as a key and signature pair.
    let mut two = signed(icp.clone(), &signer(1));
    two.witness_signatures = vec![receipt(1)];
    two.receipts = vec![(witnesses[2].clone(), witness(3).sign(&icp.raw))];
    let text = two.encode().unwrap();
    let mut log = Log::new();
    assert_eq!(log.process_stream(&text).unwrap(), vec![Outcome::Accepted]);
    assert_eq!(
        log.kel(icp.pre()).unwrap().state().unwrap().witnesses,
        witnesses
    );
}

#[test]
fn a_rotation_changes_the_witnesses_and_the_new_ones_receipt_it() {
    let terms = Inception {
        witnesses: vec![witness(1).public_key()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    };
    let icp = incept(&terms).unwrap();
    let mut first = signed(icp.clone(), &signer(1));
    first.witness_signatures = vec![IndexedSignature::both(0, witness(1).sign(&icp.raw))];
    let mut log = Log::new();
    log.process(first).unwrap();

    let rot = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(3).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![witness(1).public_key()],
        adds: vec![witness(2).public_key()],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let mut by_old_witness = signed(rot.clone(), &signer(2));
    by_old_witness.witness_signatures = vec![IndexedSignature::both(0, witness(1).sign(&rot.raw))];
    assert!(log.process(by_old_witness).is_err());
    let mut by_new_witness = signed(rot.clone(), &signer(2));
    by_new_witness.witness_signatures = vec![IndexedSignature::both(0, witness(2).sign(&rot.raw))];
    assert_eq!(log.process(by_new_witness).unwrap(), Outcome::Accepted);
}

/// Signify-TS 0.4.1, the client GLEIF recommends with KERIA 0.4.4, writes a rotation's backer
/// threshold as a JSON number (`"bt":1`) and an inception's as text. keripy takes both, and so
/// does this crate; a number that is not a whole count is still refused.
#[test]
fn a_backer_threshold_written_as_a_number_is_read_as_a_count() {
    let terms = Inception {
        witnesses: vec![witness(1).public_key()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    };
    let icp = incept(&terms).unwrap();
    let mut first = signed(icp.clone(), &signer(1));
    first.witness_signatures = vec![IndexedSignature::both(0, witness(1).sign(&icp.raw))];
    let mut log = Log::new();
    log.process(first).unwrap();

    let as_text = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(3).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    assert_eq!(as_text.ked["bt"], json!("1"));
    let with_bt = |bt: Value| {
        let mut ked = as_text.ked.clone();
        ked.insert("bt".into(), bt);
        Event::from_sad(openkeri::said::saidify(&ked, &["d"]).unwrap()).unwrap()
    };
    let witnessed = |event: &Event| {
        let mut message = signed(event.clone(), &signer(2));
        message.witness_signatures = vec![IndexedSignature::both(0, witness(1).sign(&event.raw))];
        message
    };

    for bad in [json!(-1), json!(1.5)] {
        let refused = log.process(witnessed(&with_bt(bad.clone()))).unwrap_err();
        assert!(refused.0.contains("'bt'"), "{bad}: {}", refused.0);
    }
    let as_number = with_bt(json!(1));
    assert!(as_number.text().contains(r#""bt":1,"#));
    assert_eq!(
        log.process(witnessed(&as_number)).unwrap(),
        Outcome::Accepted
    );
    let kel = log.kel(icp.pre()).unwrap();
    let state = kel.state().unwrap();
    assert_eq!((state.sn, state.witness_threshold), (1, 1));
}

#[test]
fn two_valid_events_at_one_sequence_number_are_a_fork() {
    let (mut log, icp) = started();
    let first = interact(icp.pre(), 1, icp.said(), vec![json!({ "d": "first" })]).unwrap();
    let second = interact(icp.pre(), 1, icp.said(), vec![json!({ "d": "second" })]).unwrap();
    log.process(signed(first.clone(), &signer(1))).unwrap();
    assert!(!log.kel(icp.pre()).unwrap().is_duplicitous());

    // An unsigned contradiction is refused and is no fork: anyone can write one.
    assert!(log.process(Message::new(second.clone(), vec![])).is_err());
    assert!(!log.kel(icp.pre()).unwrap().is_duplicitous());

    assert_eq!(
        log.process(signed(second.clone(), &signer(1))).unwrap(),
        Outcome::Duplicitous
    );
    let kel = log.kel(icp.pre()).unwrap();
    assert!(kel.is_duplicitous());
    // The log keeps the event it saw first, and holds the other as evidence.
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), first.said());
    assert_eq!(kel.forks().unwrap()[0].event.said(), second.said());
}

#[test]
fn a_rotation_supersedes_interactions_and_recovers_the_log() {
    let (mut log, icp) = started();
    // The signing key is compromised: someone anchors two events with it.
    let bad1 = interact(
        icp.pre(),
        1,
        icp.said(),
        vec![json!({ "d": "not the controller's" })],
    )
    .unwrap();
    let bad2 = interact(icp.pre(), 2, bad1.said(), vec![]).unwrap();
    log.process(signed(bad1.clone(), &signer(1))).unwrap();
    log.process(signed(bad2, &signer(1))).unwrap();

    // The controller rotates at the first of them, with the key only it holds.
    let recovery = rotation(icp.pre(), 1, icp.said(), &signer(2), &signer(3), vec![]);
    assert_eq!(
        log.process(signed(recovery.clone(), &signer(2))).unwrap(),
        Outcome::Recovered(2)
    );
    let kel = log.kel(icp.pre()).unwrap();
    assert_eq!(
        (kel.state().unwrap().sn, kel.state().unwrap().said.as_str()),
        (1, recovery.said())
    );
    assert_eq!(kel.superseded().unwrap().len(), 2);
    assert!(!kel.is_duplicitous());

    // A second rotation at the same place is a fork: a rotation does not supersede a rotation.
    let again = rotation(icp.pre(), 1, icp.said(), &signer(2), &signer(4), vec![]);
    assert_eq!(
        log.process(signed(again, &signer(2))).unwrap(),
        Outcome::Duplicitous
    );
    // The superseded interaction, offered again, is refused and adds no fork.
    assert!(log
        .process(signed(bad1, &signer(1)))
        .unwrap_err()
        .0
        .contains("supersedes"));
    assert_eq!(log.kel(icp.pre()).unwrap().forks().unwrap().len(), 1);
}

#[test]
fn an_abandoned_identifier_takes_no_further_events() {
    let terms = Inception {
        next: vec![],
        next_threshold: Threshold::Simple(0),
        ..Inception::single(&signer(1).public_key(), "")
    };
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    let more = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    assert!(log
        .process(signed(more, &signer(1)))
        .unwrap_err()
        .0
        .contains("abandoned"));
}

#[test]
fn events_out_of_order_or_with_a_wrong_prior_are_refused() {
    let (mut log, icp) = started();
    let skipped = interact(icp.pre(), 2, icp.said(), vec![]).unwrap();
    assert!(log
        .process(signed(skipped, &signer(1)))
        .unwrap_err()
        .0
        .contains("out of order"));
    let wrong_prior = interact(
        icp.pre(),
        1,
        "EAKCxMOuoRzREVHsHCkLilBrUXTvyenBiuM2QtV8BB0C",
        vec![],
    )
    .unwrap();
    assert!(log
        .process(signed(wrong_prior, &signer(1)))
        .unwrap_err()
        .0
        .contains("prior digest"));
}

/// A verifier's view: an issuer with a registry, and what it has issued.
struct Issuer {
    by: Signer,
    pre: String,
    registry: String,
    sn: u128,
    prior: String,
}

impl Issuer {
    /// A new identifier with key `n` (next key `n + 1`) and a registry, in `log` and `registries`.
    fn new(n: u8, log: &mut Log, registries: &mut Registries) -> Self {
        let by = signer(n);
        let icp = incept(&Inception::single(
            &by.public_key(),
            &key_digest(&signer(n + 1).public_key()),
        ))
        .unwrap();
        log.process(signed(icp.clone(), &by)).unwrap();
        let vcp = tel::registry_incept(icp.pre(), "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")
            .unwrap();
        // Before the issuer anchors it, the registry is refused.
        assert!(registries.clone().process(vcp.clone(), log).is_err());
        let mut issuer = Self {
            by,
            pre: icp.pre().into(),
            registry: vcp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        issuer.anchor(&vcp, log);
        registries.process(vcp, log).unwrap();
        issuer
    }

    fn anchor(&mut self, event: &Event, log: &mut Log) {
        let ixn = interact(
            &self.pre,
            self.sn + 1,
            &self.prior,
            vec![seal(event.pre(), event.sn().unwrap(), event.said())],
        )
        .unwrap();
        log.process(signed(ixn.clone(), &self.by)).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
    }

    fn issue(
        &mut self,
        data: Value,
        edges: Option<Value>,
        log: &mut Log,
        registries: &mut Registries,
    ) -> Credential {
        let made = credential(&Terms {
            issuer: self.pre.clone(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            registry: Some(self.registry.clone()),
            dt: "2027-03-15T00:00:00.000000+00:00".into(),
            data: data.as_object().unwrap().clone(),
            edges,
            ..Terms::default()
        })
        .unwrap();
        let iss = tel::issue(
            made.said(),
            &self.registry,
            "2027-03-15T00:00:00.000000+00:00",
        )
        .unwrap();
        assert!(registries.clone().process(iss.clone(), log).is_err());
        self.anchor(&iss, log);
        registries.process(iss, log).unwrap();
        made
    }

    fn revoke(&mut self, credential: &Credential, log: &mut Log, registries: &mut Registries) {
        let iss = tel::issue(
            credential.said(),
            &self.registry,
            "2027-03-15T00:00:00.000000+00:00",
        )
        .unwrap();
        let rev = tel::revoke(
            credential.said(),
            &self.registry,
            iss.said(),
            "2027-09-01T00:00:00.000000+00:00",
        )
        .unwrap();
        self.anchor(&rev, log);
        registries.process(rev, log).unwrap();
    }
}

#[test]
fn a_credential_verifies_when_issued_and_fails_when_revoked() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(1, &mut log, &mut registries);
    let made = issuer.issue(
        json!({ "coverage": "0.88" }),
        None,
        &mut log,
        &mut registries,
    );
    let none = |_: &str| None;

    // The same bytes parse back, and a verifier with the logs accepts them.
    let read = Credential::from_bytes(&made.raw).unwrap();
    let report = verify::credential(&read, &log, &registries, &none);
    assert!(report.ok, "{:?}", report.problems);
    assert_eq!(report.status, Status::Issued { anchored_at: 2 });
    assert_eq!(report.keys_at_issuance, vec![signer(1).public_key()]);

    // A credential the registry never recorded does not verify.
    let never = credential(&Terms {
        issuer: issuer.pre.clone(),
        registry: Some(issuer.registry.clone()),
        ..Terms::default()
    })
    .unwrap();
    assert!(!verify::credential(&never, &log, &registries, &none).ok);

    issuer.revoke(&made, &mut log, &mut registries);
    let report = verify::credential(&read, &log, &registries, &none);
    assert_eq!(
        report.status,
        Status::Revoked {
            issued_at: 2,
            revoked_at: 3
        }
    );
    assert_eq!(
        report.problems,
        vec!["The credential is revoked.".to_string()]
    );
    // A second revocation, and a second issuance, are refused.
    let iss = tel::issue(
        made.said(),
        &issuer.registry,
        "2027-03-15T00:00:00.000000+00:00",
    )
    .unwrap();
    let again = tel::revoke(
        made.said(),
        &issuer.registry,
        iss.said(),
        "2027-10-01T00:00:00.000000+00:00",
    )
    .unwrap();
    issuer.anchor(&again, &mut log);
    assert!(registries.process(again, &log).is_err());
}

#[test]
fn a_chained_credential_fails_when_the_one_it_hangs_from_is_revoked() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut verifier = Issuer::new(1, &mut log, &mut registries);
    let mut custodian = Issuer::new(11, &mut log, &mut registries);
    let figure = verifier.issue(
        json!({ "coverage": "0.88" }),
        None,
        &mut log,
        &mut registries,
    );
    let edges = json!({ "d": "", "confirms": { "n": figure.said(), "s": figure.schema() } });
    let confirmation = custodian.issue(
        json!({ "coverage": "0.88" }),
        Some(edges),
        &mut log,
        &mut registries,
    );
    assert_eq!(confirmation.edges()[0].said, figure.said());

    let held = figure.clone();
    let resolve = move |said: &str| (said == held.said()).then(|| held.clone());
    let report = verify::credential(&confirmation, &log, &registries, &resolve);
    assert!(report.ok, "{:?}", report.problems);
    assert!(report.edges[0].1.as_ref().unwrap().ok);

    // Without the credential the edge names, the chain cannot be checked.
    assert!(!verify::credential(&confirmation, &log, &registries, &|_| None).ok);

    verifier.revoke(&figure, &mut log, &mut registries);
    let report = verify::credential(&confirmation, &log, &registries, &resolve);
    assert!(!report.ok);
    assert_eq!(report.status, Status::Issued { anchored_at: 2 });
    assert_eq!(
        report.problems,
        vec!["The credential that the edge 'confirms' names does not verify.".to_string()]
    );
}

#[test]
fn a_credential_of_an_issuer_whose_log_forks_does_not_verify() {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let mut issuer = Issuer::new(1, &mut log, &mut registries);
    let made = issuer.issue(
        json!({ "coverage": "0.88" }),
        None,
        &mut log,
        &mut registries,
    );
    assert!(verify::credential(&made, &log, &registries, &|_| None).ok);
    // The issuer signs a second, different event at a sequence number its log already holds.
    let first = log
        .kel(&issuer.pre)
        .unwrap()
        .event_at(0)
        .unwrap()
        .unwrap()
        .said()
        .to_string();
    let other = interact(
        &issuer.pre,
        1,
        &first,
        vec![json!({ "d": "another history" })],
    )
    .unwrap();
    assert_eq!(
        log.process(signed(other, &issuer.by)).unwrap(),
        Outcome::Duplicitous
    );
    let report = verify::credential(&made, &log, &registries, &|_| None);
    assert!(!report.ok && report.issuer_duplicitous);
}

#[test]
fn a_rotation_may_reveal_only_some_committed_keys_and_names_their_places() {
    // Two next keys are committed to, and either may rotate.
    let terms = Inception {
        next: vec![
            key_digest(&signer(2).public_key()),
            key_digest(&signer(3).public_key()),
        ],
        next_threshold: Threshold::Simple(1),
        ..Inception::single(&signer(1).public_key(), "")
    };
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();

    // The second committed key rotates alone: it is key 0 of the rotation and place 1 of the commitment.
    let rot = rotation(icp.pre(), 1, icp.said(), &signer(3), &signer(4), vec![]);
    let same_place = Message::new(rot.clone(), vec![signer(3).sign_indexed(&rot.raw, 0)]);
    assert!(log.process(same_place).unwrap_err().0.contains("committed"));
    let unplaced = Message::new(
        rot.clone(),
        vec![IndexedSignature {
            algorithm: Default::default(),
            index: 0,
            ondex: None,
            raw: signer(3).sign(&rot.raw),
        }],
    );
    assert!(log
        .process(unplaced)
        .unwrap_err()
        .0
        .contains("next threshold"));

    let placed = IndexedSignature {
        algorithm: Default::default(),
        index: 0,
        ondex: Some(1),
        raw: signer(3).sign(&rot.raw),
    };
    let text = Message::new(rot, vec![placed.clone()]).encode().unwrap();
    assert!(
        text.contains("-AAB2AAAAB"),
        "the two-index form: {}",
        &text[text.len() - 100..]
    );
    assert_eq!(
        Message::parse_stream(&text).unwrap()[0].signatures,
        vec![placed]
    );
    assert_eq!(log.process_stream(&text).unwrap(), vec![Outcome::Accepted]);
}

// ---- One test for each rule of a log (test plan 3.3) ----
//
// `tests/RULES.md` holds the table of each rule in the README's "The rules a log enforces"
// against its test. Each test below starts from a case the log accepts and changes the one
// thing its rule covers, and the two stand side by side.

fn commit(n: u8) -> String {
    key_digest(&signer(n).public_key())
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

fn key_seal(event: &Event) -> Value {
    seal(event.pre(), event.sn().unwrap(), event.said())
}

/// Two keys (1 and 2), both of which must sign, committing to keys 3 and 4.
fn two_of_two() -> Event {
    incept(&Inception {
        keys: vec![signer(1).public_key(), signer(2).public_key()],
        threshold: Threshold::Simple(2),
        next: vec![commit(3), commit(4)],
        next_threshold: Threshold::Simple(2),
        ..Inception::single("", "")
    })
    .unwrap()
}

/// `event` signed by each of `keys`, key n at place n - 1.
fn signed_by(event: &Event, keys: &[u8]) -> Message {
    let signatures = keys
        .iter()
        .map(|&n| signer(n).sign_indexed(&event.raw, n as u32 - 1))
        .collect();
    Message::new(event.clone(), signatures)
}

/// An identifier whose key `k` is `signer(base + k)`, and the place its log has reached as its
/// controller knows it.
#[derive(Clone)]
struct Party {
    base: u8,
    k: u8,
    pre: String,
    sn: u128,
    prior: String,
    delegated: bool,
}

impl Party {
    /// The inception, its terms changed by `terms`. Nothing is processed.
    fn start(base: u8, terms: impl FnOnce(Inception) -> Inception) -> (Self, Event) {
        let icp = incept(&terms(Inception::single(
            &signer(base).public_key(),
            &commit(base + 1),
        )))
        .unwrap();
        let party = Self {
            base,
            k: 0,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            delegated: icp.ilk() == "dip",
        };
        (party, icp)
    }

    /// A new identifier, accepted into `log`.
    fn new(base: u8, log: &mut Log) -> Self {
        let (mut party, icp) = Self::start(base, |t| t);
        party.accept(&icp, log);
        party
    }

    /// The event signed by the key that signs its kind: the next key for a rotation.
    fn sign(&self, event: &Event) -> Message {
        let by = match event.ilk() {
            "rot" | "drt" => self.base + self.k + 1,
            _ => self.base + self.k,
        };
        signed(event.clone(), &signer(by))
    }

    fn ixn(&self, data: Vec<Value>) -> Event {
        interact(&self.pre, self.sn + 1, &self.prior, data).unwrap()
    }

    /// A rotation to the committed key, committing to `signer(next)`.
    fn rot_to(&self, next: u8) -> Event {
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
            data: vec![],
            delegated: self.delegated,
            config: vec![],
        })
        .unwrap()
    }

    fn rot(&self) -> Event {
        self.rot_to(self.base + self.k + 2)
    }

    fn step(&mut self, event: &Event) {
        if matches!(event.ilk(), "rot" | "drt") {
            self.k += 1;
        }
        self.sn = event.sn().unwrap();
        self.prior = event.said().into();
    }

    fn accept(&mut self, event: &Event, log: &mut Log) {
        assert_eq!(log.process(self.sign(event)).unwrap(), Outcome::Accepted);
        self.step(event);
    }

    /// Anchors a key event seal of `of` in an interaction, accepted into `log`.
    fn anchor(&mut self, of: &Event, log: &mut Log) -> Event {
        let ixn = self.ixn(vec![key_seal(of)]);
        self.accept(&ixn, log);
        ixn
    }

    fn delegate(&self, base: u8) -> (Party, Event) {
        Party::start(base, |t| Inception {
            delegator: Some(self.pre.clone()),
            ..t
        })
    }
}

// Inception.

#[test]
fn rule_inception_the_signatures_meet_the_events_own_threshold() {
    let icp = two_of_two();
    assert_eq!(
        Log::new().process(signed_by(&icp, &[1, 2])).unwrap(),
        Outcome::Accepted
    );
    refused_with(
        Log::new().process(signed_by(&icp, &[1])),
        "the signatures do not meet the signing threshold",
    );
}

// Rotation.

#[test]
fn rule_rotation_the_keys_revealed_meet_the_prior_next_threshold() {
    // Keys 2 and 3 are committed to, and both must rotate.
    let icp = incept(&Inception {
        next: vec![commit(2), commit(3)],
        next_threshold: Threshold::Simple(2),
        ..Inception::single(&signer(1).public_key(), "")
    })
    .unwrap();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    // The rotation's own threshold is one key of the two.
    let rot = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(2).public_key(), signer(3).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![commit(4)],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let by = |keys: &[u8]| {
        let signatures = keys
            .iter()
            .map(|&n| signer(n).sign_indexed(&rot.raw, n as u32 - 2))
            .collect();
        Message::new(rot.clone(), signatures)
    };
    refused_with(
        log.clone().process(by(&[2])),
        "the keys revealed do not meet the next threshold of the prior establishment event",
    );
    assert_eq!(log.process(by(&[2, 3])).unwrap(), Outcome::Accepted);
}

#[test]
fn rule_rotation_the_current_signing_key_cannot_rotate() {
    let (mut log, icp) = started();
    let by_committed = rotation(icp.pre(), 1, icp.said(), &signer(2), &signer(3), vec![]);
    let by_current = rotation(icp.pre(), 1, icp.said(), &signer(1), &signer(3), vec![]);
    refused_with(
        log.process(signed(by_current, &signer(1))),
        "key 0 is not the key the prior event committed to at place 0",
    );
    assert_eq!(
        log.process(signed(by_committed, &signer(2))).unwrap(),
        Outcome::Accepted
    );
}

// Interaction.

#[test]
fn rule_interaction_the_signatures_meet_the_current_threshold() {
    let icp = two_of_two();
    let mut log = Log::new();
    log.process(signed_by(&icp, &[1, 2])).unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    refused_with(
        log.clone().process(signed_by(&ixn, &[1])),
        "the signatures do not meet the signing threshold",
    );
    assert_eq!(
        log.process(signed_by(&ixn, &[1, 2])).unwrap(),
        Outcome::Accepted
    );
}

// Witnesses.

#[test]
fn rule_witnesses_a_receipt_message_adds_its_receipts_to_the_event_it_names() {
    let icp = incept(&Inception {
        witnesses: vec![witness(1).public_key(), witness(2).public_key()],
        witness_threshold: 1,
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let mut first = signed(icp.clone(), &signer(1));
    first.witness_signatures = vec![witness(1).sign_indexed(&icp.raw, 0)];
    let mut log = Log::new();
    log.process(first).unwrap();
    let receipt_naming = |said: &str| {
        let mut message = Message::new(receipt(icp.pre(), 0, said).unwrap(), vec![]);
        message.witness_signatures = vec![witness(2).sign_indexed(&icp.raw, 1)];
        message
    };
    // The same receipt, naming an event the log does not hold, adds nothing.
    let other = incept(&Inception::single(&signer(5).public_key(), &commit(6))).unwrap();
    refused_with(
        log.process(receipt_naming(other.said())),
        "the receipt names an event that the log of",
    );
    assert_eq!(
        log.process(receipt_naming(icp.said())).unwrap(),
        Outcome::Receipted(1)
    );
    let held = log.kel(icp.pre()).unwrap();
    assert_eq!(
        held.message_at(0)
            .unwrap()
            .unwrap()
            .witness_signatures
            .len(),
        2
    );
}

// Endorsements.

/// A receipt of the inception of `party` that `endorser` signs with `key`, naming `at`.
fn endorsement(
    log: &Log,
    party: &Party,
    endorser: &str,
    at: Option<(u128, String)>,
    key: u8,
) -> Message {
    let icp = log
        .kel(&party.pre)
        .unwrap()
        .event_at(0)
        .unwrap()
        .unwrap()
        .into_owned();
    let mut message = Message::new(receipt(&party.pre, 0, icp.said()).unwrap(), vec![]);
    message.endorse(
        endorser.into(),
        at,
        vec![signer(key).sign_indexed(&icp.raw, 0)],
    );
    message
}

#[test]
fn rule_endorsements_name_their_signer() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let endorser = Party::new(40, &mut log);
    let other = Party::new(60, &mut log);
    // Key 40 signs; the endorsement names another identifier as its signer.
    let misnamed = endorsement(&log, &party, &other.pre, Some((0, other.prior.clone())), 40);
    refused_with(log.clone().process(misnamed), "the endorsement by key 0 of");
    let named = endorsement(
        &log,
        &party,
        &endorser.pre,
        Some((0, endorser.prior.clone())),
        40,
    );
    assert_eq!(log.process(named).unwrap(), Outcome::Receipted(1));
    assert!(log.endorsed_by(&party.pre, 0, &endorser.pre).unwrap());
}

#[test]
fn rule_endorsements_are_checked_against_the_establishment_event_they_name() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let mut endorser = Party::new(40, &mut log);
    let inception = endorser.prior.clone();
    let rot = endorser.rot();
    endorser.accept(&rot, &mut log);
    // Key 40, the key of the endorser's inception, signs; the endorsement names its rotation.
    let under_rotation = endorsement(
        &log,
        &party,
        &endorser.pre,
        Some((1, rot.said().into())),
        40,
    );
    refused_with(
        log.clone().process(under_rotation),
        "the endorsement by key 0 of",
    );
    let under_inception = endorsement(&log, &party, &endorser.pre, Some((0, inception)), 40);
    assert_eq!(log.process(under_inception).unwrap(), Outcome::Receipted(1));
}

#[test]
fn rule_endorsements_that_name_no_event_are_checked_against_the_latest() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let mut endorser = Party::new(40, &mut log);
    let rot = endorser.rot();
    endorser.accept(&rot, &mut log);
    // Naming no event, the key of the inception (40) does not verify; the key of the latest
    // establishment event (41) does, and the endorsement is kept under that event.
    refused_with(
        log.clone()
            .process(endorsement(&log, &party, &endorser.pre, None, 40)),
        "the endorsement by key 0 of",
    );
    assert_eq!(
        log.process(endorsement(&log, &party, &endorser.pre, None, 41))
            .unwrap(),
        Outcome::Receipted(1)
    );
    assert_eq!(
        log.kel(&party.pre).unwrap().endorsements_at(0).unwrap()[0].at,
        Some((1, rot.said().to_string()))
    );
}

// Seals.

#[test]
fn rule_seals_have_the_labels_of_their_kind() {
    let mut log = Log::new();
    let mut delegator = Party::new(1, &mut log);
    let (child, dip) = delegator.delegate(20);
    // A key event seal's labels and one more are those of no seal: anchored, the field map is
    // data, and it delegates nothing.
    let mut more = key_seal(&dip);
    more["x"] = json!("more");
    let mut unsealed = log.clone();
    let mut unsealing = delegator.clone();
    let ixn = unsealing.ixn(vec![more]);
    unsealing.accept(&ixn, &mut unsealed);
    refused_with(
        unsealed.process(child.sign(&dip)),
        "the delegator's log does not anchor this event",
    );
    delegator.anchor(&dip, &mut log);
    assert_eq!(log.process(child.sign(&dip)).unwrap(), Outcome::Accepted);
}

/// The same for a registry event: the issuer's log anchors it in a seal, found by searching the
/// log or at the place a seal source names.
#[test]
fn rule_seals_have_the_labels_of_their_kind_in_a_registrys_anchor() {
    let mut log = Log::new();
    let mut issuer = Party::new(1, &mut log);
    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let mut more = key_seal(&vcp);
    more["x"] = json!("more");
    let mut unsealed = log.clone();
    let mut unsealing = issuer.clone();
    let ixn = unsealing.ixn(vec![more]);
    unsealing.accept(&ixn, &mut unsealed);
    let mut sourced = Message::new(vcp.clone(), vec![]);
    sourced.seal_source = Some((1, ixn.said().into()));
    let refused = Registries::new()
        .process(vcp.clone(), &unsealed)
        .unwrap_err();
    assert!(refused.0.contains("does not anchor"), "{refused}");
    let refused = Registries::new()
        .process_message(&sourced, &unsealed)
        .unwrap_err();
    assert!(refused.0.contains("does not anchor"), "{refused}");

    let ixn = issuer.anchor(&vcp, &mut log);
    sourced.seal_source = Some((1, ixn.said().into()));
    Registries::new().process(vcp, &log).unwrap();
    Registries::new().process_message(&sourced, &log).unwrap();
}

#[test]
fn rule_seals_have_their_labels_in_order() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let other = Party::new(40, &mut log);
    let in_order = json!({ "i": other.pre, "s": "0", "d": other.prior });
    let out_of_order = json!({ "s": "0", "i": other.pre, "d": other.prior });
    refused_with(
        log.clone()
            .process(party.sign(&party.ixn(vec![out_of_order]))),
        "the seal's fields are out of order",
    );
    assert_eq!(
        log.process(party.sign(&party.ixn(vec![in_order]))).unwrap(),
        Outcome::Accepted
    );
}

// Traits.

#[test]
fn rule_traits_eo_refuses_interactions() {
    let mut log = Log::new();
    let (mut eo, icp) = Party::start(1, |t| Inception {
        config: vec!["EO".into()],
        ..t
    });
    eo.accept(&icp, &mut log);
    let plain = Party::new(20, &mut log);
    refused_with(
        log.process(eo.sign(&eo.ixn(vec![]))),
        "the identifier accepts establishment events only",
    );
    assert_eq!(
        log.process(plain.sign(&plain.ixn(vec![]))).unwrap(),
        Outcome::Accepted
    );
    // A rotation is an establishment event, and the EO log takes it.
    let rot = eo.rot();
    eo.accept(&rot, &mut log);
}

#[test]
fn rule_traits_dnd_refuses_delegated_events() {
    let mut log = Log::new();
    let (mut dnd, icp) = Party::start(1, |t| Inception {
        config: vec!["DND".into()],
        ..t
    });
    dnd.accept(&icp, &mut log);
    let mut plain = Party::new(10, &mut log);
    let (under_dnd, refused) = dnd.delegate(20);
    let (under_plain, taken) = plain.delegate(40);
    dnd.anchor(&refused, &mut log);
    plain.anchor(&taken, &mut log);
    refused_with(
        log.process(under_dnd.sign(&refused)),
        "the delegator does not delegate",
    );
    assert_eq!(
        log.process(under_plain.sign(&taken)).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn rule_traits_of_rb_and_nrb_the_later_holds() {
    // One backer, which receipts the inception; the event anchors no registrar backer seal.
    let stating = |traits: &[&str]| {
        let icp = incept(&Inception {
            witnesses: vec![witness(1).public_key()],
            witness_threshold: 1,
            config: traits.iter().map(|t| t.to_string()).collect(),
            ..Inception::single(&signer(1).public_key(), &commit(2))
        })
        .unwrap();
        let mut message = signed(icp.clone(), &signer(1));
        message.witness_signatures = vec![witness(1).sign_indexed(&icp.raw, 0)];
        message
    };
    // NRB later: the backer is a witness.
    let mut log = Log::new();
    let message = stating(&["RB", "NRB"]);
    assert_eq!(log.process(message.clone()).unwrap(), Outcome::Accepted);
    let kel = log.kel(message.event.pre()).unwrap();
    assert!(!kel.state().unwrap().registrar_backers);
    // RB later: the backer is a registrar, and needs its seal.
    refused_with(
        Log::new().process(stating(&["NRB", "RB"])),
        "anchors no registrar backer seal for it",
    );
}

// Fields.

/// The inception's fields rebuilt by `change`, its digest made again, read as an event is read.
fn remade(
    event: &Event,
    change: impl Fn(Vec<(String, Value)>) -> Vec<(String, Value)>,
) -> openkeri::error::Result<Event> {
    let fields: Vec<(String, Value)> = event
        .ked
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let sad = change(fields).into_iter().collect();
    let text = openkeri::said::serialize(&openkeri::said::saidify(&sad, &["d", "i"]).unwrap());
    Event::parse(&text)
}

/// The inception remade unchanged is read and accepted.
fn remade_whole() -> Event {
    let icp = incept(&Inception::single(&signer(1).public_key(), &commit(2))).unwrap();
    let whole = remade(&icp, |f| f).unwrap();
    assert_eq!(
        Log::new()
            .process(signed(whole.clone(), &signer(1)))
            .unwrap(),
        Outcome::Accepted
    );
    whole
}

#[test]
fn rule_fields_an_event_has_the_fields_of_its_type() {
    let icp = remade_whole();
    let short = remade(&icp, |f| f.into_iter().filter(|(n, _)| n != "c").collect());
    let refused = short.unwrap_err();
    assert!(
        refused
            .0
            .contains("the fields of a version 1 'icp' event are"),
        "{refused}"
    );
}

#[test]
fn rule_fields_an_event_has_its_fields_in_their_order() {
    let icp = remade_whole();
    let swapped = remade(&icp, |mut f| {
        let kt = f.iter().position(|(n, _)| n == "kt").unwrap();
        let k = f.iter().position(|(n, _)| n == "k").unwrap();
        f.swap(kt, k);
        f
    });
    let refused = swapped.unwrap_err();
    assert!(
        refused
            .0
            .contains("the fields of a version 1 'icp' event are"),
        "{refused}"
    );
}

#[test]
fn rule_fields_an_event_has_no_other_fields() {
    let icp = remade_whole();
    let extra = remade(&icp, |mut f| {
        f.push(("x".into(), json!("anything")));
        f
    });
    let refused = extra.unwrap_err();
    assert!(
        refused
            .0
            .contains("the fields of a version 1 'icp' event are"),
        "{refused}"
    );
}

// Delegation.

#[test]
fn rule_delegation_the_delegators_log_anchors_the_event_in_a_seal() {
    let mut log = Log::new();
    let mut delegator = Party::new(1, &mut log);
    let (child, dip) = delegator.delegate(20);
    refused_with(
        log.process(child.sign(&dip)),
        "the delegator's log does not anchor this event",
    );
    delegator.anchor(&dip, &mut log);
    assert_eq!(log.process(child.sign(&dip)).unwrap(), Outcome::Accepted);
    assert_eq!(
        log.kel(&child.pre).unwrap().state().unwrap().delegator,
        Some(delegator.pre.clone())
    );
}

// Recovery.

#[test]
fn rule_recovery_only_where_no_rotation_is_accepted_there_or_later() {
    let mut log = Log::new();
    let mut party = Party::new(1, &mut log);
    let at_one = party.clone();
    let ixn = party.ixn(vec![]);
    party.accept(&ixn, &mut log);
    let recovery = at_one.rot_to(9);
    // Only an interaction at sequence number 1 and after: the rotation supersedes it.
    assert_eq!(
        log.clone().process(at_one.sign(&recovery)).unwrap(),
        Outcome::Recovered(1)
    );
    // A rotation accepted later, at sequence number 2: the same rotation is a fork.
    let later = party.rot();
    party.accept(&later, &mut log);
    assert_eq!(
        log.process(at_one.sign(&recovery)).unwrap(),
        Outcome::Duplicitous
    );
    assert_eq!(
        log.kel(&party.pre)
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        ixn.said()
    );

    // A rotation accepted there, at sequence number 1: a second rotation there is a fork.
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let first = party.rot();
    log.process(party.sign(&first)).unwrap();
    assert_eq!(
        log.process(party.sign(&party.rot_to(9))).unwrap(),
        Outcome::Duplicitous
    );
    assert_eq!(
        log.kel(&party.pre)
            .unwrap()
            .event_at(1)
            .unwrap()
            .unwrap()
            .said(),
        first.said()
    );
}

// First seen.

/// A log in which a rotation at sequence number 1 superseded an interaction: the inception, the
/// interaction and the rotation.
fn recovered() -> (Log, Party, [Event; 3]) {
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, |t| t);
    party.accept(&icp, &mut log);
    let at_one = party.clone();
    let ixn = party.ixn(vec![]);
    party.accept(&ixn, &mut log);
    let rot = at_one.rot();
    assert_eq!(
        log.process(at_one.sign(&rot)).unwrap(),
        Outcome::Recovered(1)
    );
    (log, at_one, [icp, ixn, rot])
}

#[test]
fn rule_first_seen_each_accepted_event_gets_a_number() {
    let mut log = Log::new();
    let (mut party, icp) = Party::start(1, |t| t);
    party.accept(&icp, &mut log);
    let ixn = party.ixn(vec![]);
    // Refused, the interaction gets none.
    assert!(log.process(signed(ixn.clone(), &signer(9))).is_err());
    assert_eq!(
        log.kel(&party.pre).unwrap().first_seen(ixn.said()).unwrap(),
        None
    );
    party.accept(&ixn, &mut log);
    let kel = log.kel(&party.pre).unwrap();
    assert_eq!(kel.first_seen(icp.said()).unwrap(), Some(0));
    assert_eq!(kel.first_seen(ixn.said()).unwrap(), Some(1));
}

#[test]
fn rule_first_seen_superseded_events_stay() {
    let (log, party, [_, ixn, rot]) = recovered();
    let kel = log.kel(&party.pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), rot.said());
    assert_eq!(kel.superseded().unwrap().len(), 1);
    assert_eq!(kel.superseded().unwrap()[0].event.said(), ixn.said());
    assert_eq!(kel.first_seen(ixn.said()).unwrap(), Some(1));
}

#[test]
fn rule_first_seen_the_log_replays_every_event_in_the_order_it_saw_them() {
    let (log, party, [icp, ixn, rot]) = recovered();
    let kel = log.kel(&party.pre).unwrap();
    let replayed: Vec<(u128, String)> = kel
        .replay()
        .map(Result::unwrap)
        .map(|(number, m)| (number, m.event.said().to_string()))
        .collect();
    // Not the order of sequence numbers: the interaction and the rotation are both at 1.
    assert_eq!(
        replayed,
        [(0, icp.said()), (1, ixn.said()), (2, rot.said())].map(|(n, said)| (n, said.to_string()))
    );
}

// Local and remote.

#[test]
fn rule_local_an_identifier_the_validator_controls() {
    let (party, icp) = Party::start(1, |t| t);
    let mut log = Log::new();
    log.own(&party.pre);
    refused_with(log.process(party.sign(&icp)), "this validator controls");
    assert_eq!(
        log.process_local(party.sign(&icp)).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn rule_local_an_identifier_the_validator_witnesses() {
    let icp = incept(&Inception {
        witnesses: vec![witness(1).public_key()],
        witness_threshold: 1,
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let mut log = Log::new();
    log.own(&witness(1).public_key());
    refused_with(
        log.process(signed(icp.clone(), &signer(1))),
        "a witness takes the events it witnesses from a local source",
    );
    assert_eq!(
        log.process_local(signed(icp, &signer(1))).unwrap(),
        Outcome::Accepted
    );
}

#[test]
fn rule_local_an_identifier_the_validator_delegates() {
    let mut log = Log::new();
    let (mut delegator, icp) = Party::start(1, |t| t);
    log.own(&delegator.pre);
    log.process_local(delegator.sign(&icp)).unwrap();
    delegator.step(&icp);
    let (child, dip) = delegator.delegate(20);
    let approval = delegator.ixn(vec![key_seal(&dip)]);
    log.process_local(delegator.sign(&approval)).unwrap();
    refused_with(
        log.process(child.sign(&dip)),
        "a delegator approves delegated events from a local source",
    );
    assert_eq!(
        log.process_local(child.sign(&dip)).unwrap(),
        Outcome::Accepted
    );
}

// Escrow: `Log::process` refuses, `Log::receive` holds, and the cure takes the event in.

#[test]
fn rule_escrow_an_event_that_arrived_before_the_one_it_follows() {
    let (mut party, icp) = Party::start(1, |t| t);
    let first = party.sign(&icp);
    party.step(&icp);
    let early = party.sign(&party.ixn(vec![]));
    let mut log = Log::new();
    refused_with(log.process(early.clone()), "is out of order");
    assert_eq!(
        log.receive(early, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    assert!(log.kel(&party.pre).is_none());
    assert_eq!(
        log.receive(first, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
    assert_eq!(log.kel(&party.pre).unwrap().state().unwrap().sn, 1);
}

#[test]
fn rule_escrow_an_event_with_too_few_signatures() {
    let icp = two_of_two();
    let mut log = Log::new();
    refused_with(
        log.process(signed_by(&icp, &[1])),
        "the signatures do not meet the signing threshold",
    );
    assert_eq!(
        log.receive(signed_by(&icp, &[1]), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::PartlySigned)
    );
    assert_eq!(
        log.receive(signed_by(&icp, &[2]), Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
}

#[test]
fn rule_escrow_an_event_with_too_few_witness_receipts() {
    let icp = incept(&Inception {
        witnesses: vec![witness(1).public_key()],
        witness_threshold: 1,
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let mut log = Log::new();
    refused_with(
        log.process(signed(icp.clone(), &signer(1))),
        "the event needs 1 witness receipts and has 0",
    );
    assert_eq!(
        log.receive(signed(icp.clone(), &signer(1)), Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    let mut rct = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    rct.witness_signatures = vec![witness(1).sign_indexed(&icp.raw, 0)];
    assert_eq!(log.receive(rct, Source::Remote).unwrap(), Outcome::Accepted);
    assert!(log.escrowed().is_empty());
}

#[test]
fn rule_escrow_a_delegated_event_its_delegator_has_not_yet_anchored() {
    let mut log = Log::new();
    let mut delegator = Party::new(1, &mut log);
    let (child, dip) = delegator.delegate(20);
    assert_eq!(
        log.receive(child.sign(&dip), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Delegation)
    );
    delegator.anchor(&dip, &mut log);
    assert!(log.escrowed().is_empty());
    assert!(log.kel(&child.pre).is_some());
}

#[test]
fn rule_escrow_a_receipt_for_an_event_not_yet_held() {
    let icp = incept(&Inception {
        witnesses: vec![witness(1).public_key(), witness(2).public_key()],
        witness_threshold: 1,
        ..Inception::single(&signer(1).public_key(), &commit(2))
    })
    .unwrap();
    let mut rct = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    rct.witness_signatures = vec![witness(2).sign_indexed(&icp.raw, 1)];
    let mut log = Log::new();
    refused_with(
        log.process(rct.clone()),
        "the receipt names an event that the log of",
    );
    assert_eq!(
        log.receive(rct, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Receipt)
    );
    let mut event = signed(icp.clone(), &signer(1));
    event.witness_signatures = vec![witness(1).sign_indexed(&icp.raw, 0)];
    assert_eq!(
        log.receive(event, Source::Remote).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
    let kel = log.kel(icp.pre()).unwrap();
    assert_eq!(
        kel.message_at(0).unwrap().unwrap().witness_signatures.len(),
        2
    );
}

#[test]
fn rule_escrow_an_endorsement_whose_signers_log_is_not_yet_held() {
    let mut log = Log::new();
    let party = Party::new(1, &mut log);
    let (mut endorser, icp) = Party::start(40, |t| t);
    let message = endorsement(
        &log,
        &party,
        &endorser.pre,
        Some((0, endorser.prior.clone())),
        40,
    );
    refused_with(log.process(message.clone()), "the log of the endorser");
    assert_eq!(
        log.receive(message, Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Endorsement)
    );
    endorser.accept(&icp, &mut log);
    assert!(log.escrowed().is_empty());
    assert!(log.endorsed_by(&party.pre, 0, &endorser.pre).unwrap());
}

#[test]
fn rule_escrow_a_remote_event_that_must_come_from_a_local_source() {
    let (party, icp) = Party::start(1, |t| t);
    let mut log = Log::new();
    log.own(&party.pre);
    assert_eq!(
        log.receive(party.sign(&icp), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::Misfit)
    );
    assert_eq!(
        log.receive(party.sign(&icp), Source::Local).unwrap(),
        Outcome::Accepted
    );
    assert!(log.escrowed().is_empty());
}

/// Interactions at sequence numbers 1 and 2 of an identifier whose inception is not held.
fn early_ones() -> (Message, Message, Message) {
    let (mut party, icp) = Party::start(1, |t| t);
    let first = party.sign(&icp);
    party.step(&icp);
    let one = party.ixn(vec![]);
    let at_one = party.sign(&one);
    party.step(&one);
    (first, at_one, party.sign(&party.ixn(vec![])))
}

#[test]
fn rule_escrow_has_a_limit() {
    let (_, one, two) = early_ones();
    let mut log = Log::new();
    log.escrow_limit = 2;
    let mut full = log.clone();
    full.escrow_limit = 1;
    for log in [&mut log, &mut full] {
        assert_eq!(
            log.receive(one.clone(), Source::Remote).unwrap(),
            Outcome::Escrowed(Escrow::OutOfOrder)
        );
    }
    assert_eq!(
        log.receive(two.clone(), Source::Remote).unwrap(),
        Outcome::Escrowed(Escrow::OutOfOrder)
    );
    refused_with(full.receive(two, Source::Remote), "and the escrow is full");
    assert_eq!((log.escrowed().len(), full.escrowed().len()), (2, 1));
}

#[test]
fn rule_escrow_the_caller_drops_what_has_waited_too_long() {
    let (first, one, _) = early_ones();
    let mut log = Log::new();
    log.receive(one, Source::Remote).unwrap();
    let mut kept = log.clone();
    log.retain_escrowed(|_| false);
    assert!(log.escrowed().is_empty());
    for log in [&mut log, &mut kept] {
        log.receive(first.clone(), Source::Remote).unwrap();
    }
    let sn = |log: &Log| log.kel(first.event.pre()).unwrap().state().unwrap().sn;
    // Dropped, the interaction is not taken when the inception comes; kept, it is.
    assert_eq!((sn(&log), sn(&kept)), (0, 1));
}
