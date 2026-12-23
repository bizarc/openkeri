//! Roadmap row K21: keripy's transaction state query, answered with signed
//! notices of a registry's state and a credential's, and the queries a
//! mailbox holds for a seal kept in the store.

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::http::{self, Request, Response};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::notice::Standing;
use openkeri::observer::Observer;
use openkeri::store::{self, Store, Stored};
use openkeri::tel;
use openkeri::tsn::{self, CredentialState, RegistryState, State};
use openkeri::witness::Witness;
use serde_json::{json, Value};

const NOW: &str = "2026-12-08T10:00:00.000000+00:00";
const CREDENTIAL: &str = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn backer(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// A controller with one key, and its events as it makes them.
struct Controller {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
    sent: Vec<Message>,
}

impl Controller {
    fn new(key: u8, witnesses: Vec<String>) -> Self {
        let terms = Inception {
            witness_threshold: witnesses.len() as u64,
            witnesses,
            ..Inception::single(
                &signer(key).public_key(),
                &key_digest(&signer(key + 1).public_key()),
            )
        };
        let icp = incept(&terms).unwrap();
        Self {
            key,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            sent: vec![signed(icp, &signer(key))],
        }
    }

    fn anchor(&mut self, seals: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        let message = signed(ixn, &signer(self.key));
        self.sent.push(message.clone());
        message
    }

    /// A registry event with the key event that anchors it.
    fn publish(&mut self, event: Event) -> (Message, Message) {
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        let anchoring = self.anchor(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((self.sn, self.prior.clone()));
        (anchoring, message)
    }
}

struct Host {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn answer(&mut self, request: &Request) -> Response {
        http::witness(
            &mut self.witness,
            &mut self.endpoints,
            &mut self.mailbox,
            request,
            NOW,
        )
    }

    fn post(&mut self, message: &Message) -> Response {
        self.answer(&http::post(message, None, "/").unwrap())
    }
}

/// keripy's query at the route `tsn`, signed by the issuer.
fn ask(issuer: &Controller, registry: &str, credential: Option<&str>) -> Message {
    let query = http::transaction_state_query(registry, credential, NOW).unwrap();
    let mut message = Message::new(query.clone(), vec![]);
    message.endorsements.push(openkeri::event::Endorsement {
        pre: issuer.pre.clone(),
        at: None,
        signatures: vec![signer(issuer.key).sign_indexed(&query.raw, 0)],
    });
    message
}

#[test]
fn a_witness_answers_the_transaction_state_query_with_signed_notices() {
    let mut host = Host {
        witness: Witness::new(backer(0)).unwrap(),
        endpoints: Endpoints::new(),
        mailbox: Mailbox::new(),
    };
    let own = host.witness.pre().to_string();
    let mut issuer = Controller::new(1, vec![own.clone()]);
    assert!(host.post(&issuer.sent[0]).status < 300);

    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let (anchoring, vcp) = issuer.publish(vcp);
    assert!(host.post(&anchoring).status < 300);
    assert_eq!(host.post(&vcp).status, 204);
    let (anchoring, iss) = issuer.publish(tel::issue(CREDENTIAL, &registry, NOW).unwrap());
    assert!(host.post(&anchoring).status < 300);
    assert_eq!(host.post(&iss).status, 204);
    let issued_by = issuer.prior.clone();

    // The registry alone: one reply, at keripy's route, signed by the witness.
    let response = host.post(&ask(&issuer, &registry, None));
    assert_eq!(response.status, 200, "{}", response.reason());
    let replies = Message::parse_bytes(&response.body).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].event.ilk(), "rpy");
    assert_eq!(
        replies[0].event.ked["r"],
        json!(format!("/tsn/registry/{own}"))
    );
    let Value::Object(a) = &replies[0].event.ked["a"] else {
        panic!("the reply carries a record");
    };
    let labels: Vec<&str> = a.keys().map(String::as_str).collect();
    assert_eq!(
        labels,
        ["vn", "i", "s", "d", "ii", "dt", "et", "bt", "b", "c"]
    );
    assert_eq!(a["c"], json!(["NB"]));
    let states = http::transaction_states(&response, &own, &Log::new()).unwrap();
    let [State::Registry(state)] = states.as_slice() else {
        panic!("one registry state");
    };
    assert_eq!(
        (state.registry.as_str(), state.sn, state.said.as_str()),
        (registry.as_str(), 0, vcp.event.said())
    );
    assert_eq!(
        (state.issuer.as_str(), state.ilk.as_str(), state.dt.as_str()),
        (issuer.pre.as_str(), "vcp", NOW)
    );

    // The registry and one credential: two replies, the credential's anchored by the issuer's
    // event at sequence number 2. The answer is left in the asker's mailbox too.
    let response = host.post(&ask(&issuer, &registry, Some(CREDENTIAL)));
    assert_eq!(response.status, 200, "{}", response.reason());
    let replies = Message::parse_bytes(&response.body).unwrap();
    assert_eq!(
        replies[1].event.ked["r"],
        json!(format!("/tsn/credential/{own}"))
    );
    let Value::Object(a) = &replies[1].event.ked["a"] else {
        panic!("the reply carries a record");
    };
    let labels: Vec<&str> = a.keys().map(String::as_str).collect();
    assert_eq!(labels, ["vn", "i", "s", "d", "ri", "ra", "a", "dt", "et"]);
    assert_eq!(a["ra"], json!({}));
    assert_eq!(a["a"], json!({ "s": 2, "d": issued_by }));
    let states = http::transaction_states(&response, &own, &Log::new()).unwrap();
    let [State::Registry(_), State::Credential(credential)] = states.as_slice() else {
        panic!("a registry state, then a credential state");
    };
    assert_eq!(
        (
            credential.credential.as_str(),
            credential.sn,
            credential.ilk.as_str()
        ),
        (CREDENTIAL, 0, "iss")
    );
    assert_eq!(credential.said, iss.event.said());
    let mut places = [("/reply".to_string(), 0)].into_iter().collect();
    let left = host.mailbox.stream(&issuer.pre, &mut places).unwrap();
    assert_eq!(Message::parse_bytes(&left).unwrap().len(), 3);

    // Checked against the registries held: the same, then behind once the credential is
    // revoked, ahead where nothing is held, and in conflict where an event differs.
    let held = &host.witness.tel;
    let log = &host.witness.log;
    let before = states[1].clone();
    assert_eq!(tsn::compare(&states[0], held, log).unwrap(), Standing::Same);
    assert_eq!(tsn::compare(&before, held, log).unwrap(), Standing::Same);
    assert_eq!(
        tsn::compare(&before, &tel::Registries::new(), log).unwrap(),
        Standing::Ahead
    );
    let mut forged = credential.clone();
    forged.said = "EForgedForgedForgedForgedForgedForgedForged0".into();
    assert_eq!(
        tsn::compare(&State::Credential(forged), held, log).unwrap(),
        Standing::Conflicts
    );
    let (anchoring, rev) =
        issuer.publish(tel::revoke(CREDENTIAL, &registry, iss.event.said(), NOW).unwrap());
    assert!(host.post(&anchoring).status < 300);
    assert_eq!(host.post(&rev).status, 204);
    assert_eq!(
        tsn::compare(&before, &host.witness.tel, &host.witness.log).unwrap(),
        Standing::Behind
    );
    let response = host.post(&ask(&issuer, &registry, Some(CREDENTIAL)));
    let states = http::transaction_states(&response, &own, &Log::new()).unwrap();
    let State::Credential(revoked) = &states[1] else {
        panic!("a credential state");
    };
    assert_eq!((revoked.sn, revoked.ilk.as_str()), (1, "rev"));

    // A credential the registry does not hold gets no record: the registry's state goes back
    // alone. A registry not held is refused.
    let response = host.post(&ask(
        &issuer,
        &registry,
        Some("ENotIssuedNotIssuedNotIssuedNotIssuedNotIs"),
    ));
    assert_eq!(Message::parse_bytes(&response.body).unwrap().len(), 1);
    assert_eq!(
        host.post(&ask(&issuer, "ENoSuchRegistry", None)).status,
        404
    );

    // The notices are not taken from another signer.
    let response = host.post(&ask(&issuer, &registry, None));
    let other = backer(9).public_key();
    let refused = http::transaction_states(&response, &other, &Log::new()).unwrap_err();
    assert!(refused.0.contains("not signed by"), "{refused}");
}

#[test]
fn an_observer_has_no_key_to_sign_a_transaction_state_notice() {
    let issuer = Controller::new(1, vec![]);
    let mut observer = Observer::new();
    let query = http::post(&ask(&issuer, "ESomeRegistry", None), None, "/").unwrap();
    let response = http::observer(
        &mut observer,
        &mut Endpoints::new(),
        &mut Mailbox::new(),
        &query,
        NOW,
    );
    assert_eq!(response.status, 400);
    assert!(
        response.reason().contains("no key"),
        "{}",
        response.reason()
    );
}

#[test]
fn a_state_record_is_read_with_its_fields_in_order() {
    let registry = RegistryState {
        registry: "ERegistry".into(),
        sn: 1,
        said: "EManagement".into(),
        issuer: "EIssuer".into(),
        dt: NOW.into(),
        ilk: "vrt".into(),
        backer_threshold: 1,
        backers: vec!["BBacker".into()],
        config: vec![],
    };
    let sad = registry.to_sad();
    assert_eq!(sad["s"], json!("1"));
    assert_eq!(sad["bt"], json!("1"));
    assert_eq!(RegistryState::from_sad(&sad).unwrap(), registry);
    let mut reordered = sad.clone();
    let issuer = reordered.remove("ii").unwrap();
    reordered.insert("ii".into(), issuer);
    assert!(RegistryState::from_sad(&reordered).is_err());

    let credential = CredentialState {
        credential: "ECredential".into(),
        sn: 1,
        said: "ERevocation".into(),
        registry: "ERegistry".into(),
        management: json!({ "i": "ERegistry", "s": "1", "d": "EManagement" })
            .as_object()
            .unwrap()
            .clone(),
        anchor: (7, "EAnchor".into()),
        dt: NOW.into(),
        ilk: "brv".into(),
    };
    let sad = credential.to_sad();
    assert_eq!(sad["a"], json!({ "s": 7, "d": "EAnchor" }));
    assert_eq!(CredentialState::from_sad(&sad).unwrap(), credential);
    // An anchor's place written as hex text is read too.
    let mut hex = sad.clone();
    hex["a"] = json!({ "s": "7", "d": "EAnchor" });
    assert_eq!(CredentialState::from_sad(&hex).unwrap(), credential);
}

#[test]
fn a_query_that_waits_for_a_seal_is_kept_in_the_store() {
    let mut controller = Controller::new(1, vec![]);
    let mut log = Log::new();
    log.receive(controller.sent[0].clone(), Source::Local)
        .unwrap();
    let seal = json!({ "i": "ESomeData", "s": "0", "d": "ESomeData" });

    // The query waits, and the mailbox is written to a store and opened from it again, as a
    // host that starts again opens it.
    let mut mailbox = Mailbox::new();
    mailbox.wait("EAsker", &controller.pre, &seal);
    let (_, kept) = Stored::new(mailbox, store::Memory::new())
        .unwrap()
        .into_parts();
    let mut opened = Stored::open(kept, |s| Mailbox::open(s)).unwrap();

    // Once the log anchors the seal, the query is answered from the mailbox opened again, and
    // the store no longer holds it.
    log.receive(controller.anchor(vec![seal.clone()]), Source::Local)
        .unwrap();
    let answered = opened
        .update(|mailbox| mailbox.answer(&log, &controller.pre, NOW))
        .unwrap()
        .unwrap();
    assert_eq!(answered, 1);
    let mut places = [("/replay".to_string(), 0)].into_iter().collect();
    let replay = opened.held_mut().stream("EAsker", &mut places).unwrap();
    assert_eq!(Message::parse_bytes(&replay).unwrap().len(), 2);
    let (_, kept) = opened.into_parts();
    let mut again = Mailbox::open(&kept).unwrap();
    assert_eq!(again.answer(&log, &controller.pre, NOW).unwrap(), 0);

    // A mailbox read through its store keeps them the same way.
    let mut through = Mailbox::open_through(&kept).unwrap();
    through.wait(
        "EAsker",
        &controller.pre,
        &json!({ "i": "EOther", "s": "0", "d": "EOther" }),
    );
    let (_, kept) = Stored::new(through, kept).unwrap().into_parts();
    let opened = Mailbox::open_through(&kept).unwrap();
    let (_, kept) = Stored::new(opened, kept).unwrap().into_parts();
    assert_eq!(kept.range("mailbox.waiting", &[]).unwrap().len(), 1);
}
