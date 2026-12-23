//! Rules of the specifications that the crate broke or skipped before
//! roadmap row K1, each with the failure it exists to catch: a witness whose
//! key can rotate, an event with a field out of place, a receipt sent on its
//! own, a credential chained to one issued to someone else, an edge that
//! cannot be read, and a caller that hands over the wrong credential.

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::event::{incept, interact, receipt, seal, Event, Inception, Message};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::said;
use openkeri::tel::{self, Registries};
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

fn single(n: u8) -> Inception {
    Inception::single(
        &signer(n).public_key(),
        &key_digest(&signer(n + 1).public_key()),
    )
}

// ---- a witness's key cannot rotate ----

#[test]
fn a_witness_with_a_transferable_key_is_refused() {
    // A witness is named by a key that cannot rotate; here one is named by a key that can.
    let terms = Inception {
        witnesses: vec![witness(1).public_key(), signer(9).public_key()],
        witness_threshold: 1,
        ..single(1)
    };
    let icp = incept(&terms).unwrap();
    let mut message = signed(icp.clone(), &signer(1));
    message.witness_signatures = vec![IndexedSignature::both(0, witness(1).sign(&icp.raw))];
    let refused = Log::new().process(message).unwrap_err();
    assert!(
        refused.0.contains("a witness's key cannot rotate"),
        "{refused}"
    );
}

// ---- an event read is held to its fields and their order ----

/// The inception's fields rebuilt by `change`, with the digest made again so that only the fields differ.
fn remade(event: &Event, change: impl Fn(Vec<(String, Value)>) -> Vec<(String, Value)>) -> String {
    let fields: Vec<(String, Value)> = event
        .ked
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let sad = change(fields).into_iter().collect();
    said::serialize(&said::saidify(&sad, &["d", "i"]).unwrap())
}

#[test]
fn an_event_with_a_field_added_missing_or_out_of_place_is_refused() {
    let icp = incept(&single(1)).unwrap();
    assert!(Event::parse(&icp.text()).is_ok());

    let extra = remade(&icp, |mut f| {
        f.push(("x".into(), json!("anything")));
        f
    });
    let refused = Event::parse(&extra).unwrap_err();
    assert!(refused.0.contains("fields"), "{refused}");

    let swapped = remade(&icp, |mut f| {
        let (kt, k) = (
            f.iter().position(|(n, _)| n == "kt").unwrap(),
            f.iter().position(|(n, _)| n == "k").unwrap(),
        );
        f.swap(kt, k);
        f
    });
    assert!(Event::parse(&swapped).unwrap_err().0.contains("fields"));

    let short = remade(&icp, |f| f.into_iter().filter(|(n, _)| n != "c").collect());
    assert!(Event::parse(&short).unwrap_err().0.contains("fields"));
}

#[test]
fn a_registry_event_with_a_field_added_is_refused() {
    let iss = tel::issue(
        "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
        "EBllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
        "2027-03-15T00:00:00.000000+00:00",
    )
    .unwrap();
    let mut sad = iss.ked.clone();
    sad.insert("x".into(), json!("anything"));
    let raw = said::serialize(&said::saidify(&sad, &["d"]).unwrap());
    assert!(Event::parse(&raw).unwrap_err().0.contains("fields"));
}

// ---- a receipt sent on its own counts ----

#[test]
fn a_receipt_message_adds_its_receipts_to_the_event_it_names() {
    let witnesses: Vec<String> = (1..=3).map(|n| witness(n).public_key()).collect();
    let icp = incept(&Inception {
        witnesses,
        witness_threshold: 1,
        ..single(1)
    })
    .unwrap();
    let by = |n: u8| IndexedSignature::both(n as u32 - 1, witness(n).sign(&icp.raw));
    let mut first = signed(icp.clone(), &signer(1));
    first.witness_signatures = vec![by(1)];
    let mut log = Log::new();
    assert_eq!(log.process(first).unwrap(), Outcome::Accepted);
    let receipts = |log: &Log| {
        let kel = log.kel(icp.pre()).unwrap();
        let m = kel.messages().map(Result::unwrap).next().unwrap();
        m.witness_signatures.len() + m.receipts.len()
    };
    assert_eq!(receipts(&log), 1);

    // Witness 2 receipts by its place in the list, witness 3 by its key; the message goes through the stream form.
    let mut rct = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    rct.witness_signatures = vec![by(2)];
    rct.receipts = vec![(witness(3).public_key(), witness(3).sign(&icp.raw))];
    let outcomes = log.process_stream(&rct.encode().unwrap()).unwrap();
    assert_eq!(outcomes, vec![Outcome::Receipted(2)]);
    assert_eq!(receipts(&log), 3);

    // The same receipts again add nothing.
    assert_eq!(log.process(rct.clone()).unwrap(), Outcome::Receipted(0));
    assert_eq!(receipts(&log), 3);

    // A receipt that does not verify is refused, and so is one for an event the log does not hold.
    let mut forged = Message::new(receipt(icp.pre(), 0, icp.said()).unwrap(), vec![]);
    forged.witness_signatures = vec![IndexedSignature::both(1, witness(3).sign(&icp.raw))];
    assert!(log
        .process(forged)
        .unwrap_err()
        .0
        .contains("does not verify"));
    let mut unknown = Message::new(receipt(icp.pre(), 1, icp.said()).unwrap(), vec![]);
    unknown.witness_signatures = vec![by(2)];
    assert!(log
        .process(unknown)
        .unwrap_err()
        .0
        .contains("does not hold"));
    let mut other = Message::new(
        receipt(icp.pre(), 0, "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q").unwrap(),
        vec![],
    );
    other.witness_signatures = vec![by(2)];
    assert!(log.process(other).unwrap_err().0.contains("does not hold"));
}

// ---- credentials and their edges ----

const DT: &str = "2027-03-15T00:00:00.000000+00:00";
const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

struct Issuer {
    by: Signer,
    pre: String,
    registry: String,
    sn: u128,
    prior: String,
}

impl Issuer {
    fn new(n: u8, log: &mut Log, registries: &mut Registries) -> Self {
        let icp = incept(&single(n)).unwrap();
        log.process(signed(icp.clone(), &signer(n))).unwrap();
        let vcp = tel::registry_incept(icp.pre(), "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")
            .unwrap();
        let mut issuer = Self {
            by: signer(n),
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
        recipient: Option<&str>,
        edges: Option<Value>,
        log: &mut Log,
        registries: &mut Registries,
    ) -> Credential {
        let made = credential(&Terms {
            issuer: self.pre.clone(),
            schema: SCHEMA.into(),
            registry: Some(self.registry.clone()),
            recipient: recipient.map(str::to_string),
            dt: DT.into(),
            data: json!({ "coverage": "0.88" }).as_object().unwrap().clone(),
            edges,
            ..Terms::default()
        })
        .unwrap();
        let iss = tel::issue(made.said(), &self.registry, DT).unwrap();
        self.anchor(&iss, log);
        registries.process(iss, log).unwrap();
        made
    }
}

/// Two issuers and a third identifier that issues nothing here.
fn parties() -> (Log, Registries, Issuer, Issuer, Issuer) {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let a = Issuer::new(1, &mut log, &mut registries);
    let b = Issuer::new(11, &mut log, &mut registries);
    let c = Issuer::new(21, &mut log, &mut registries);
    (log, registries, a, b, c)
}

fn problems(
    near: &Credential,
    far: &Credential,
    log: &Log,
    registries: &Registries,
) -> Vec<String> {
    let held = far.clone();
    let resolve = move |said: &str| (said == held.said()).then(|| held.clone());
    verify::credential(near, log, registries, &resolve).problems
}

#[test]
fn a_credential_chained_to_one_issued_to_someone_else_does_not_verify() {
    let (mut log, mut registries, mut a, mut b, mut c) = parties();
    // A issues to B. B may chain from it; C may not.
    let far = a.issue(Some(&b.pre.clone()), None, &mut log, &mut registries);
    let edge = |extra: Value| {
        let mut e = json!({ "n": far.said(), "s": SCHEMA });
        e.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Some(json!({ "d": "", "source": e }))
    };

    let by_recipient = b.issue(None, edge(json!({})), &mut log, &mut registries);
    assert_eq!(
        problems(&by_recipient, &far, &log, &registries),
        Vec::<String>::new()
    );

    let by_another = c.issue(None, edge(json!({})), &mut log, &mut registries);
    let found = problems(&by_another, &far, &log, &registries);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("was issued to another identifier"),
        "{found:?}"
    );

    // The same holds when the edge states the rule, and the edge may lift it.
    let stated = c.issue(None, edge(json!({ "o": "I2I" })), &mut log, &mut registries);
    assert!(
        problems(&stated, &far, &log, &registries)[0].contains("was issued to another identifier")
    );
    let lifted = c.issue(
        None,
        edge(json!({ "o": "NI2I" })),
        &mut log,
        &mut registries,
    );
    assert_eq!(
        problems(&lifted, &far, &log, &registries),
        Vec::<String>::new()
    );

    // The delegated form of the rule holds for the recipient itself, and not for an identifier it did not delegate.
    let delegated = b.issue(
        None,
        edge(json!({ "o": "DI2I" })),
        &mut log,
        &mut registries,
    );
    assert_eq!(
        problems(&delegated, &far, &log, &registries),
        Vec::<String>::new()
    );
    let not_delegated = c.issue(
        None,
        edge(json!({ "o": "DI2I" })),
        &mut log,
        &mut registries,
    );
    assert!(problems(&not_delegated, &far, &log, &registries)[0]
        .contains("was issued to another identifier"));

    // NOT inverts whether the far credential verifies: it does, so the edge does not hold.
    let inverted = b.issue(None, edge(json!({ "o": "NOT" })), &mut log, &mut registries);
    assert!(problems(&inverted, &far, &log, &registries)[0].contains("states NOT"));
}

#[test]
fn a_credential_issued_to_no_one_may_be_chained_from_by_anyone() {
    let (mut log, mut registries, mut a, _b, mut c) = parties();
    let far = a.issue(None, None, &mut log, &mut registries);
    let near = c.issue(
        None,
        Some(json!({ "d": "", "source": { "n": far.said() } })),
        &mut log,
        &mut registries,
    );
    assert_eq!(
        problems(&near, &far, &log, &registries),
        Vec::<String>::new()
    );
    // Stated outright, the rule needs a recipient to compare with.
    let stated = c.issue(
        None,
        Some(json!({ "d": "", "source": { "n": far.said(), "o": "I2I" } })),
        &mut log,
        &mut registries,
    );
    assert!(problems(&stated, &far, &log, &registries)[0].contains("names no recipient"));
}

#[test]
fn an_edge_the_crate_cannot_read_is_reported() {
    let (mut log, mut registries, mut a, _b, mut c) = parties();
    let far = a.issue(None, None, &mut log, &mut registries);
    let unread = |edges: Value, c: &mut Issuer, log: &mut Log, registries: &mut Registries| {
        let near = c.issue(None, Some(edges), log, registries);
        problems(&near, &far, log, registries)
    };

    // The edge given as one digest: the far digest, or the edge's own digest. The text does not
    // say which. A held credential with that digest settles it; with none held, it is reported.
    let found = unread(
        json!({ "d": "", "source": far.said() }),
        &mut c,
        &mut log,
        &mut registries,
    );
    assert_eq!(found, Vec::<String>::new());
    let found = unread(
        json!({ "d": "", "source": far.schema() }),
        &mut c,
        &mut log,
        &mut registries,
    );
    assert!(
        found.len() == 1 && found[0].contains("edge 'source'") && found[0].contains("one digest"),
        "{found:?}"
    );

    // An edge inside a nested group is followed.
    let found = unread(
        json!({ "d": "", "group": { "source": { "n": far.said() } } }),
        &mut c,
        &mut log,
        &mut registries,
    );
    assert_eq!(found, Vec::<String>::new());

    // The edges as a list, as the reference implementation's version 1 vector writes them.
    let found = unread(json!([far.said()]), &mut c, &mut log, &mut registries);
    assert!(
        found.len() == 1 && found[0].contains("edges block"),
        "{found:?}"
    );

    // Reserved fields of the block are not edges, and the group's operator is applied.
    let found = unread(
        json!({ "d": "", "u": "0ABhY2Rlc3BlY3dvcmtyYXcw", "o": "AND", "source": { "n": far.said() } }),
        &mut c,
        &mut log,
        &mut registries,
    );
    assert_eq!(found, Vec::<String>::new());
    let found = unread(
        json!({ "d": "", "o": "OR", "source": { "n": far.said() } }),
        &mut c,
        &mut log,
        &mut registries,
    );
    assert_eq!(found, Vec::<String>::new());
    // An operator that is not one of the six makes the section unreadable, which is reported.
    let found = unread(
        json!({ "d": "", "o": "XOR", "source": { "n": far.said() } }),
        &mut c,
        &mut log,
        &mut registries,
    );
    assert!(
        found.len() == 1 && found[0].contains("not well formed"),
        "{found:?}"
    );
}

#[test]
fn a_credential_handed_over_for_an_edge_must_be_the_one_the_edge_names() {
    let (mut log, mut registries, mut a, mut b, mut c) = parties();
    let far = a.issue(None, None, &mut log, &mut registries);
    let other = b.issue(None, None, &mut log, &mut registries);
    let near = c.issue(
        None,
        Some(json!({ "d": "", "source": { "n": far.said() } })),
        &mut log,
        &mut registries,
    );
    // A caller that answers every edge with the same credential.
    let found = problems_with(&near, &other, &log, &registries);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("is not the one the edge names"),
        "{found:?}"
    );
}

fn problems_with(
    near: &Credential,
    always: &Credential,
    log: &Log,
    registries: &Registries,
) -> Vec<String> {
    let held = always.clone();
    let resolve = move |_: &str| Some(held.clone());
    verify::credential(near, log, registries, &resolve).problems
}
