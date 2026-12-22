//! Roadmap row K14, the part in this crate: the mailbox, a witness that
//! signs what is posted to `/`, and the list of identifiers a witness
//! serves. The services that run these are in the sibling crate
//! `openkeri-serve`.

use std::collections::BTreeMap;

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, Endorsement, Event, Inception, Message, Pathed};
use openkeri::http::{self, Request, Response};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::{self, Mailbox};
use openkeri::store::{Memory, Stored};
use openkeri::witness::Witness;

const NOW: &str = "2026-12-07T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

/// An inception of the identifier keyed by `base`, with these witnesses.
fn inception(base: u8, witnesses: &[u8]) -> Message {
    let terms = Inception {
        witnesses: witnesses
            .iter()
            .map(|n| witness_key(*n).public_key())
            .collect(),
        witness_threshold: witnesses.len().min(1) as u64,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    };
    let event = incept(&terms).unwrap();
    let signature = signer(base).sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// A message signed by an identifier whose keys rotate, as keripy endorses a query.
fn endorsed(event: Event, pre: &str, by: &Signer) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.endorsements.push(Endorsement {
        pre: pre.into(),
        at: None,
        signatures: vec![by.sign_indexed(&event.raw, 0)],
    });
    message
}

struct Host {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn new(n: u8) -> Self {
        Self {
            witness: Witness::new(witness_key(n)).unwrap(),
            endpoints: Endpoints::new(),
            mailbox: Mailbox::new(),
        }
    }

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

fn topics(names: &[&str]) -> BTreeMap<String, u64> {
    names.iter().map(|name| (name.to_string(), 0)).collect()
}

/// The mailbox query of `pre` at the host, signed with `by` in the name of `signer_pre`.
fn reads(host: &Host, pre: &str, signer_pre: &str, by: &Signer, names: &[&str]) -> Message {
    let query = mailbox::query(pre, NOW, pre, host.witness.pre(), &topics(names)).unwrap();
    endorsed(query, signer_pre, by)
}

#[test]
fn a_witness_signs_an_event_posted_to_it_and_leaves_the_receipt_in_the_mailbox() {
    let mut host = Host::new(1);
    let icp = inception(1, &[1]);
    let pre = icp.event.pre().to_string();

    // Posted to `/`, as keripy's command line posts it: taken, and nothing comes back.
    assert_eq!(host.post(&icp).status, 204);
    assert_eq!(host.mailbox.count(&pre, "/receipt").unwrap(), 1);

    // The controller reads its mailbox with a signed query, and finds the receipt.
    let query = reads(&host, &pre, &pre, &signer(1), &["/receipt", "/reply"]);
    let response = host.post(&query);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("Content-Type"), Some("text/event-stream"));
    assert!(response.body.starts_with(b"retry: 5000\n\n"));
    let deliveries = mailbox::deliveries(&response.body);
    assert_eq!(deliveries.len(), 1);
    assert_eq!(
        (deliveries[0].place, deliveries[0].topic.as_str()),
        (0, "/receipt")
    );
    let receipt = Message::parse_bytes(&deliveries[0].message)
        .unwrap()
        .remove(0);
    assert_eq!(receipt.event.ilk(), "rct");
    assert_eq!(receipt.witness_signatures.len(), 1);

    // The places move past what was read, so the next query finds nothing new.
    let mut next = topics(&["/receipt", "/reply"]);
    mailbox::read(&mut next, &deliveries);
    assert_eq!(next["/receipt"], 1);
    assert!(host.mailbox.events(&pre, &mut next).unwrap().is_empty());

    // The request names whose mailbox it reads, for a host that keeps the connection open.
    let request = http::post(&query, None, "/").unwrap();
    let (whose, from) = http::following(&request).unwrap();
    assert_eq!((whose.as_str(), from["/receipt"]), (pre.as_str(), 0));
    assert!(http::following(&http::post(&icp, None, "/").unwrap()).is_none());

    // An event that does not name the witness is held as any validator holds it: no receipt.
    let other = inception(5, &[2]);
    assert_eq!(host.post(&other).status, 204);
    assert_eq!(
        host.mailbox.count(other.event.pre(), "/receipt").unwrap(),
        0
    );
    assert!(host.witness.log.kel(other.event.pre()).is_none());
}

#[test]
fn only_the_recipient_or_a_member_of_it_reads_a_mailbox() {
    let mut host = Host::new(1);
    let icp = inception(1, &[1]);
    let pre = icp.event.pre().to_string();
    host.post(&icp);

    // A stranger with a log of its own signs the query: refused.
    let stranger = inception(7, &[]);
    let stranger_pre = stranger.event.pre().to_string();
    host.post(&stranger);
    let query = reads(&host, &pre, &stranger_pre, &signer(7), &["/receipt"]);
    assert_eq!(host.post(&query).status, 403);

    // A signature that does not verify: refused as any forged query is.
    let forged = reads(&host, &pre, &pre, &signer(9), &["/receipt"]);
    assert_eq!(host.post(&forged).status, 400);

    // No signature: refused.
    let bare = mailbox::query(&pre, NOW, &pre, host.witness.pre(), &topics(&["/receipt"]));
    assert_eq!(host.post(&Message::new(bare.unwrap(), vec![])).status, 400);

    // A signer whose log is not held cannot be checked yet.
    let unknown = inception(11, &[]);
    let query = reads(&host, &pre, unknown.event.pre(), &signer(11), &["/receipt"]);
    assert_eq!(host.post(&query).status, 404);

    // An identifier that holds one of the recipient's keys signs for it, as a member of a
    // group signs for the group: a second identifier with the same signing key.
    let member = {
        let terms = Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(30).public_key()),
        );
        let event = incept(&terms).unwrap();
        let signature = signer(1).sign_indexed(&event.raw, 0);
        Message::new(event, vec![signature])
    };
    let member_pre = member.event.pre().to_string();
    assert_ne!(member_pre, pre);
    host.post(&member);
    let query = reads(&host, &pre, &member_pre, &signer(1), &["/receipt"]);
    assert_eq!(host.post(&query).status, 200);
}

#[test]
fn a_forwarded_message_is_kept_for_its_recipient_with_all_it_carries() {
    let mut host = Host::new(1);
    // The recipient and the sender are both known to the host.
    let recipient = inception(1, &[1]);
    let sender = inception(3, &[]);
    let (to, from) = (
        recipient.event.pre().to_string(),
        sender.event.pre().to_string(),
    );
    host.post(&recipient);
    host.post(&sender);

    // What is forwarded: a key event with its controller's signature and a witness's, which
    // the pathed attachment must carry whole.
    let mut wrapped = inception(20, &[2]);
    wrapped
        .witness_signatures
        .push(witness_key(2).sign_indexed(&wrapped.event.raw, 0));
    let mut forward = mailbox::forwarding(&from, NOW, &to, "delegate", &wrapped).unwrap();
    forward.endorsements.push(Endorsement {
        pre: from.clone(),
        at: None,
        signatures: vec![signer(3).sign_indexed(&forward.event.raw, 0)],
    });

    // It reads back from its bytes as it was written, attachments included.
    let bytes = forward.encode_bytes().unwrap();
    let read = Message::parse_bytes(&bytes).unwrap().remove(0);
    assert_eq!(read, forward);
    assert_eq!(read.pathed[0].path, "-e-evt");
    let (pre, topic, inner) = mailbox::forwarded(&read).unwrap();
    assert_eq!((pre.as_str(), topic.as_str()), (to.as_str(), "/delegate"));
    assert_eq!(inner, wrapped);
    assert_eq!(
        Pathed::of("-e-evt", &wrapped).message(&read.event).unwrap(),
        wrapped
    );

    // The host keeps it, and the recipient reads it.
    assert_eq!(host.post(&forward).status, 204);
    let query = reads(&host, &to, &to, &signer(1), &["/delegate"]);
    let deliveries = mailbox::deliveries(&host.post(&query).body);
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].message, wrapped.encode_bytes().unwrap());

    // A forwarding message that is not signed by its sender is refused; one from a sender
    // whose log is not held waits; neither is kept.
    let mut forged = mailbox::forwarding(&from, NOW, &to, "delegate", &wrapped).unwrap();
    forged.endorsements.push(Endorsement {
        pre: from.clone(),
        at: None,
        signatures: vec![signer(9).sign_indexed(&forged.event.raw, 0)],
    });
    assert_eq!(host.post(&forged).status, 400);
    let unknown = inception(40, &[]);
    let from = unknown.event.pre().to_string();
    let mut early = mailbox::forwarding(&from, NOW, &to, "delegate", &wrapped).unwrap();
    early.endorsements.push(Endorsement {
        pre: from,
        at: None,
        signatures: vec![signer(40).sign_indexed(&early.event.raw, 0)],
    });
    assert_eq!(host.post(&early).status, 404);
    assert_eq!(host.mailbox.count(&to, "/delegate").unwrap(), 1);

    // Any other exchange message is still not taken here.
    assert!(mailbox::forwarded(&recipient).is_err());
}

/// One operation of the JSON interface, which must succeed.
fn ask(operation: &str, args: serde_json::Value) -> serde_json::Value {
    let answer: serde_json::Value =
        serde_json::from_str(&openkeri::api::call(operation, &args.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{answer}");
    answer
}

#[test]
fn a_registry_event_or_a_credential_of_version_2_is_forwarded_as_any_message_is() {
    let mut host = Host::new(1);
    let recipient = inception(1, &[1]);
    let sender = inception(3, &[]);
    let (to, from) = (
        recipient.event.pre().to_string(),
        sender.event.pre().to_string(),
    );
    host.post(&recipient);
    host.post(&sender);
    let rip = ask(
        "registry.incept",
        serde_json::json!({ "issuer": from, "nonce": "0AAxyHwW6htOZ_rANOaZb2N2", "dt": NOW, "version": 2 }),
    );
    let credential = ask(
        "credential",
        serde_json::json!({
            "issuer": from, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
            "registry": rip["registry"], "dt": NOW, "data": { "grade": 86 }, "version": 2,
        }),
    );
    for text in [&rip["event"], &credential["credential"]] {
        let raw = text.as_str().unwrap().as_bytes();
        let wrapped = Message::new(
            Event::body(openkeri::said::Kind::Json, raw).unwrap(),
            vec![],
        );
        let mut forward = mailbox::forwarding(&from, NOW, &to, "credential", &wrapped).unwrap();
        forward.endorsements.push(Endorsement {
            pre: from.clone(),
            at: None,
            signatures: vec![signer(3).sign_indexed(&forward.event.raw, 0)],
        });
        let read = Message::parse_bytes(&forward.encode_bytes().unwrap())
            .unwrap()
            .remove(0);
        let (_, _, inner) = mailbox::forwarded(&read).unwrap();
        assert_eq!(inner, wrapped);
        assert_eq!(host.post(&forward).status, 204);
    }
    let query = reads(&host, &to, &to, &signer(1), &["/credential"]);
    assert_eq!(mailbox::deliveries(&host.post(&query).body).len(), 2);
}

#[test]
fn the_answer_to_a_query_also_goes_to_the_mailbox_of_an_asker_who_is_known() {
    let mut host = Host::new(1);
    let icp = inception(1, &[1]);
    let pre = icp.event.pre().to_string();
    host.post(&icp);
    let own = host.witness.pre().to_string();

    // A key state query, signed by the controller.
    let query = endorsed(
        http::state_query(&pre, &own, NOW).unwrap(),
        &pre,
        &signer(1),
    );
    let response = host.post(&query);
    assert_eq!(response.status, 200);
    let held = host.mailbox.from(&pre, "/reply", 0).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1, response.body.as_slice());

    // A log query: each event of the log is one message under `/replay`.
    let mut q = openkeri::said::Sad::new();
    q.insert("i".into(), pre.clone().into());
    q.insert("src".into(), own.clone().into());
    let heading = openkeri::routed::Heading {
        sender: &pre,
        dt: NOW,
        route: "logs",
    };
    let logs = openkeri::routed::query(heading, "", q, openkeri::event::Format::V1).unwrap();
    assert_eq!(host.post(&endorsed(logs, &pre, &signer(1))).status, 200);
    let replay = host.mailbox.from(&pre, "/replay", 0).unwrap();
    assert_eq!(replay.len(), 1);
    let replayed = Message::parse_bytes(&replay[0].1).unwrap().remove(0);
    assert_eq!(replayed.event.said(), icp.event.said());

    // An asker whose key does not rotate has no log here and no mailbox.
    let asker = witness_key(50);
    let query = http::state_query(&pre, &own, NOW).unwrap();
    let mut message = Message::new(query.clone(), vec![]);
    message
        .receipts
        .push((asker.public_key(), asker.sign(&query.raw)));
    assert_eq!(host.post(&message).status, 200);
    assert_eq!(
        host.mailbox.count(&asker.public_key(), "/reply").unwrap(),
        0
    );
}

#[test]
fn a_mailbox_query_on_a_direct_connection_gets_the_messages_as_they_are() {
    let mut host = Host::new(1);
    let icp = inception(1, &[1]);
    let pre = icp.event.pre().to_string();

    // The event on a direct connection: the receipt comes back, and is in the mailbox too.
    let back = http::witness_stream(
        &mut host.witness,
        &mut host.endpoints,
        &mut host.mailbox,
        &icp.encode_bytes().unwrap(),
        NOW,
    );
    assert_eq!(Message::parse_bytes(&back).unwrap()[0].event.ilk(), "rct");
    assert_eq!(host.mailbox.count(&pre, "/receipt").unwrap(), 1);

    let query = reads(&host, &pre, &pre, &signer(1), &["/receipt"]);
    let answer = http::witness_stream(
        &mut host.witness,
        &mut host.endpoints,
        &mut host.mailbox,
        &query.encode_bytes().unwrap(),
        NOW,
    );
    assert_eq!(answer, back);
}

#[test]
fn a_witness_with_a_list_signs_only_for_the_identifiers_on_it() {
    let mut host = Host::new(1);
    let (served, other) = (inception(1, &[1]), inception(5, &[1]));
    let pre = served.event.pre().to_string();
    assert!(host.witness.serves(other.event.pre()));
    host.witness.serve_only(Some(vec![pre.clone()]));
    assert!(host.witness.serves(&pre) && !host.witness.serves(other.event.pre()));

    let at_receipts = |message: &Message| http::post(message, None, "/receipts").unwrap();
    assert_eq!(host.answer(&at_receipts(&served)).status, 200);
    let refused = host.answer(&at_receipts(&other));
    assert_eq!(refused.status, 403);
    assert!(refused.reason().contains("does not serve"));
    // Nothing of the other identifier is held, by either door.
    assert!(host.witness.log.kel(other.event.pre()).is_none());
    assert_eq!(host.post(&other).status, 204);
    assert!(host.witness.log.kel(other.event.pre()).is_none());
    assert_eq!(
        host.mailbox.count(other.event.pre(), "/receipt").unwrap(),
        0
    );

    // With the list lifted the witness signs for it.
    host.witness.serve_only(None);
    assert_eq!(host.answer(&at_receipts(&other)).status, 200);
}

#[test]
fn a_mailbox_is_written_to_a_store_and_opens_from_it() {
    let mut stored = Stored::new(Mailbox::new(), Memory::new()).unwrap();
    stored
        .update(|mailbox| {
            assert_eq!(mailbox.put("EAbc", "receipt", b"one").unwrap(), 0);
            assert_eq!(mailbox.put("EAbc", "/receipt", b"two").unwrap(), 1);
            assert_eq!(mailbox.put("EAbc", "/reply", b"three").unwrap(), 0);
            assert_eq!(mailbox.put("EXyz", "/receipt", b"four").unwrap(), 0);
        })
        .unwrap();
    let (_, store) = stored.into_parts();
    assert_eq!(store.len(), 4);

    let opened = Mailbox::open(&store).unwrap();
    let held = opened.from("EAbc", "/receipt", 0).unwrap();
    assert_eq!(held, vec![(0, b"one".to_vec()), (1, b"two".to_vec())]);
    assert_eq!(opened.from("EAbc", "/receipt", 1).unwrap().len(), 1);
    assert_eq!(opened.from("EAbc", "/receipt", 2).unwrap().len(), 0);
    assert_eq!(opened.count("EXyz", "/receipt").unwrap(), 1);
    assert_eq!(opened.count("EXyz", "/reply").unwrap(), 0);

    // Opened, it takes more at the next place, and writes only what is new.
    let mut stored = Stored::open(store, |store| Mailbox::open(store)).unwrap();
    stored
        .update(|mailbox| assert_eq!(mailbox.put("EAbc", "/receipt", b"five").unwrap(), 2))
        .unwrap();
    assert_eq!(stored.store().len(), 5);
}

#[test]
fn an_answer_that_is_still_arriving_gives_only_its_whole_events() {
    let mut mailbox = Mailbox::new();
    mailbox
        .put("EAbc", "/receipt", b"{\"v\":\"one\"}-AAB")
        .unwrap();
    mailbox.put("EAbc", "/receipt", b"{\"v\":\"two\"}").unwrap();
    let mut from = topics(&["/receipt"]);
    let mut stream = mailbox::opening();
    stream.extend(mailbox.events("EAbc", &mut from).unwrap());
    assert_eq!(mailbox::deliveries(&stream).len(), 2);
    // Cut inside the second event: the first alone is whole.
    let cut = &stream[..stream.len() - 5];
    let whole = mailbox::deliveries(cut);
    assert_eq!(whole.len(), 1);
    assert_eq!(whole[0].message, b"{\"v\":\"one\"}-AAB");
    assert!(mailbox::deliveries(b"retry: 5000\n\n").is_empty());
    assert!(mailbox::deliveries(b"").is_empty());
}

#[test]
fn a_place_in_a_mailbox_is_decimal_digits_alone() {
    // An event whose place is not decimal digits alone lacks its place, and is left out.
    let event = |id: &str| format!("id: {id}\nevent: /receipt\ndata: x\n\n").into_bytes();
    assert_eq!(mailbox::deliveries(&event("7"))[0].place, 7);
    for bad in ["+7", "-7", "0x7", "7.0", ""] {
        assert!(mailbox::deliveries(&event(bad)).is_empty(), "{bad}");
    }
    // A header's place that is not decimal digits alone leaves its topic where it is.
    let mut places = BTreeMap::new();
    mailbox::placed(&mut places, "/reply=+3, /receipt=4, /credential=-1");
    assert_eq!(places.len(), 1, "{places:?}");
    assert_eq!(places.values().copied().collect::<Vec<u64>>(), [4]);
}

// ---- registrars and observers ----

mod registries {
    use super::*;
    use openkeri::event::{interact, Format};
    use openkeri::observer::Observer;
    use openkeri::registrar::{self, Registrar};
    use openkeri::registry;
    use openkeri::said::Kind;
    use openkeri::seal::Seal;
    use openkeri::tel::{self, Status};
    use serde_json::{json, Value};

    const CREDENTIAL: &str = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";

    /// An issuer with one key, whose events are sent on as it makes them.
    struct Issuer {
        pre: String,
        sn: u128,
        prior: String,
        sent: Vec<Message>,
    }

    impl Issuer {
        fn new() -> Self {
            let icp = inception(1, &[]);
            Self {
                pre: icp.event.pre().into(),
                sn: 0,
                prior: icp.event.said().into(),
                sent: vec![icp],
            }
        }

        /// Anchors data in the issuer's log, and gives the place of the anchoring event.
        fn anchor(&mut self, data: Vec<Value>) -> (u128, String) {
            let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
            self.sn += 1;
            self.prior = ixn.said().into();
            let signature = signer(1).sign_indexed(&ixn.raw, 0);
            self.sent.push(Message::new(ixn, vec![signature]));
            (self.sn, self.prior.clone())
        }

        /// A registry event of keripy's kind, anchored, as the message that carries it.
        fn publish(&mut self, event: Event) -> Message {
            let seal = json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
            let at = self.anchor(vec![seal]);
            let mut message = Message::new(event, vec![]);
            message.seal_source = Some(at);
            message
        }
    }

    struct Desk {
        observer: Observer,
        endpoints: Endpoints,
        mailbox: Mailbox,
    }

    impl Desk {
        fn new() -> Self {
            Self {
                observer: Observer::new(),
                endpoints: Endpoints::new(),
                mailbox: Mailbox::new(),
            }
        }

        fn answer(&mut self, request: &Request) -> Response {
            http::observer(
                &mut self.observer,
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

    #[test]
    fn a_registrar_publishes_a_registry_and_an_observer_keeps_a_copy_for_verifiers() {
        let mut issuer = Issuer::new();
        let vcp = tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")
            .unwrap();
        let registry = vcp.pre().to_string();
        let vcp = issuer.publish(vcp);
        let iss = issuer.publish(tel::issue(CREDENTIAL, &registry, NOW).unwrap());

        // The issuer hands its registrar the registry events first: they wait for the log.
        let mut registrar = Desk::new();
        assert_eq!(registrar.post(&vcp).status, 204);
        assert_eq!(registrar.post(&iss).status, 204);
        assert_eq!(
            registrar
                .observer
                .tel
                .status(&registry, CREDENTIAL)
                .unwrap(),
            Status::NotIssued
        );
        let asks = Request::get(&format!("/query?typ=tel&reg={registry}&vcid={CREDENTIAL}"));
        assert_eq!(registrar.answer(&asks).status, 404);
        // Then its log, which anchors them.
        for message in &issuer.sent {
            assert_eq!(registrar.post(message).status, 204);
        }
        assert!(matches!(
            registrar
                .observer
                .tel
                .status(&registry, CREDENTIAL)
                .unwrap(),
            Status::Issued { .. }
        ));

        // An observer fetches the issuer's log and the registry from the registrar, as a
        // verifier would, and holds the same state without reaching the issuer.
        let mut observer = Desk::new();
        let log = registrar.answer(&http::log_query(&issuer.pre, None));
        assert_eq!(log.status, 200);
        assert_eq!(observer.answer(&http::put(&log.body, "/")).status, 204);
        let events = registrar.answer(&asks);
        assert_eq!(events.status, 200);
        assert_eq!(Message::parse_bytes(&events.body).unwrap().len(), 2);
        assert_eq!(observer.answer(&http::put(&events.body, "/")).status, 204);
        assert!(matches!(
            observer.observer.tel.status(&registry, CREDENTIAL).unwrap(),
            Status::Issued { .. }
        ));
        // It serves what it holds in turn, byte for byte.
        assert_eq!(observer.answer(&asks).body, events.body);
        let whole = Request::get(&format!("/query?typ=tel&reg={registry}"));
        assert_eq!(observer.answer(&whole).body, events.body);

        // A revocation reaches the registrar, and the observer after its next fetch.
        let prior = iss.event.said().to_string();
        let rev = issuer.publish(tel::revoke(CREDENTIAL, &registry, &prior, NOW).unwrap());
        registrar.post(issuer.sent.last().unwrap());
        assert_eq!(registrar.post(&rev).status, 204);
        let log = registrar.answer(&http::log_query(&issuer.pre, Some(issuer.sn)));
        observer.answer(&http::put(&log.body, "/"));
        let events = registrar.answer(&asks);
        observer.answer(&http::put(&events.body, "/"));
        assert!(matches!(
            observer.observer.tel.status(&registry, CREDENTIAL).unwrap(),
            Status::Revoked { .. }
        ));

        // A registry event that names an anchor which does not seal it is refused, and is no
        // part of what is served.
        let stray = tel::issue(
            "EKf2BYqmLm0Z1h3vqQ1r6J2b6v7Q5Z1h3vqQ1r6J2b6v",
            &registry,
            NOW,
        )
        .unwrap();
        let mut unanchored = Message::new(stray, vec![]);
        unanchored.seal_source = Some((issuer.sn, issuer.prior.clone()));
        assert_eq!(registrar.post(&unanchored).status, 400);
        assert_eq!(
            Message::parse_bytes(&registrar.answer(&whole).body)
                .unwrap()
                .len(),
            3
        );

        // What it holds opens again from a store.
        let stored = Stored::new(observer.observer, Memory::new()).unwrap();
        let (_, store) = stored.into_parts();
        let opened = Observer::open(&store).unwrap();
        assert!(matches!(
            opened.tel.status(&registry, CREDENTIAL).unwrap(),
            Status::Revoked { .. }
        ));
    }

    #[test]
    fn the_specifications_registry_travels_as_a_stream_of_its_events() {
        let mut issuer = Issuer::new();
        let format = Format::v2(Kind::Json);
        let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", NOW, format).unwrap();
        let rd = rip.registry().to_string();
        issuer.anchor(vec![rip.anchor().unwrap()]);
        let upd = registry::update(&rd, 1, rip.said(), NOW, CREDENTIAL, "issued", format).unwrap();
        issuer.anchor(vec![upd.anchor().unwrap()]);
        let stream: Vec<u8> = [rip.raw.clone(), upd.raw.clone()].concat();

        let mut registrar = Desk::new();
        let hand = |stream: &[u8]| Request {
            method: "PUT".into(),
            path: "/registry".into(),
            headers: vec![],
            body: stream.to_vec(),
        };
        // Before the issuer's log is held nothing anchors the events.
        assert_eq!(registrar.answer(&hand(&stream)).status, 400);
        for message in &issuer.sent {
            registrar.post(message);
        }
        assert_eq!(registrar.answer(&hand(&stream)).status, 204);
        assert!(matches!(
            registrar.observer.registries.state(&rd, CREDENTIAL).unwrap(),
            registry::State::Stated(standing) if standing.state == "issued"
        ));

        // An observer fetches the stream and holds the same.
        let served = registrar.answer(&Request::get(&format!("/registry/{rd}")));
        assert_eq!((served.status, &served.body), (200, &stream));
        let mut observer = Desk::new();
        let log = registrar.answer(&http::log_query(&issuer.pre, None));
        observer.answer(&http::put(&log.body, "/"));
        assert_eq!(observer.answer(&hand(&served.body)).status, 204);
        assert_eq!(
            observer.observer.registries.state(&rd, CREDENTIAL).unwrap(),
            registrar
                .observer
                .registries
                .state(&rd, CREDENTIAL)
                .unwrap()
        );
        assert_eq!(
            observer.answer(&Request::get("/registry/ENone")).status,
            404
        );
        assert_eq!(observer.answer(&hand(b"-AAB")).status, 400);
    }

    #[test]
    fn a_ledger_registrar_owes_its_ledger_an_entry_for_each_event_it_registers() {
        let own = witness_key(0).public_key();
        let block = registrar::describe(vec![("ledger", json!("example-ledger"))]).unwrap();
        let terms = Inception {
            data: vec![Seal::backer(&own, block["d"].as_str().unwrap())
                .unwrap()
                .to_json()],
            witnesses: vec![own.clone()],
            witness_threshold: 1,
            config: vec!["RB".into()],
            ..Inception::single(
                &signer(1).public_key(),
                &key_digest(&signer(2).public_key()),
            )
        };
        let event = incept(&terms).unwrap();
        let pre = event.pre().to_string();
        let icp = Message::new(event.clone(), vec![signer(1).sign_indexed(&event.raw, 0)]);

        let mut registrar = Registrar::new(&own).unwrap();
        let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
        let mut answer = |registrar: &mut Registrar, request: &Request| {
            http::registrar(registrar, &mut endpoints, &mut mailbox, request, NOW)
        };

        // Posted for registration: taken, with the entry to anchor in the answer.
        let response = answer(
            &mut registrar,
            &http::post(&icp, None, "/receipts").unwrap(),
        );
        assert_eq!(response.status, 202);
        let entry: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(entry, json!({"i": pre, "s": "0", "d": event.said()}));
        assert_eq!(registrar.due().len(), 1);
        // Posted again before the ledger is written: still one entry owed.
        answer(&mut registrar, &http::post(&icp, None, "/").unwrap());
        assert_eq!(registrar.due().len(), 1);

        // The service writes the entry and reports it: nothing is owed, and the event counts.
        let due = registrar.due()[0].clone();
        registrar.anchored(&due).unwrap();
        assert!(registrar.due().is_empty());
        assert!(registrar.log.on_ledger(&pre, event.said(), &own).unwrap());
        answer(
            &mut registrar,
            &http::post(&icp, None, "/receipts").unwrap(),
        );
        assert!(registrar.due().is_empty());

        // An event that does not name it is held as a validator holds it, and refused at
        // `/receipts`.
        let other = inception(5, &[]);
        let refused = answer(
            &mut registrar,
            &http::post(&other, None, "/receipts").unwrap(),
        );
        assert_eq!(refused.status, 400);
        assert_eq!(
            answer(&mut registrar, &http::post(&other, None, "/").unwrap()).status,
            204
        );
        // It serves the logs it holds as any party does.
        assert_eq!(
            answer(&mut registrar, &http::log_query(&pre, None)).status,
            200
        );
    }
}
