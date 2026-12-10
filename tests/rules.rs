//! The crate's own rules, each with the failure it exists to catch: a key
//! that was not committed to, too few witness receipts, a fork, recovery by
//! rotation, an abandoned identifier, and a credential that is not issued,
//! is revoked, or hangs from one that is.

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::event::{incept, interact, rotate, seal, Event, Inception, Message, Rotation};
use openkeri::kel::{Log, Outcome};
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
    assert!(verify::signed_at(kel, 0, b"a statement", &old));
    assert!(!verify::signed_at(kel, 1, b"a statement", &old));
    assert!(verify::signed_at(
        kel,
        2,
        b"a statement",
        &[signer(2).sign_indexed(b"a statement", 0)]
    ));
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
    assert_eq!(kel.event_at(1).unwrap().said(), first.said());
    assert_eq!(kel.forks[0].event.said(), second.said());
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
    assert_eq!(kel.superseded.len(), 2);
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
    assert_eq!(log.kel(icp.pre()).unwrap().forks.len(), 1);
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
