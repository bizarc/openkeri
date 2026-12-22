//! Roadmap row K7: the routed messages (query, reply, prod, bare, exchange
//! inception and exchange) in JSON and in the native form, how their
//! signatures are checked against key state, exchange transactions, the
//! acceptance rules for stored records, endpoint authorizations,
//! introductions by URL as data, key state notices, signatures on a part of
//! a message, and a message enclosed in a group.

use openkeri::bada::{Basis, Record, Records, Taken};
use openkeri::cesr::Counter;
use openkeri::endpoint::{self, Endpoints, Oobi, Outcome as Took};
use openkeri::event::{
    incept, interact, rotate, Endorsement, Event, Format, Inception, Message, Pathed, Rotation,
};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::native;
use openkeri::notice::{self, Notice, Standing};
use openkeri::routed::{self, Author, Checked, Class, Exchanges, Heading};
use openkeri::said::{self, Kind, Sad};
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

const T0: &str = "2026-12-06T10:00:00.000000+00:00";
const T1: &str = "2026-12-06T10:00:01.000000+00:00";
const T2: &str = "2026-12-06T10:00:02.000000+00:00";
const NONCE: &str = "0ABrZXJpc3BlY3dvcmtyYXcw";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/keri_spec_k7.json")).unwrap()
}

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn map(value: Value) -> Sad {
    value.as_object().unwrap().clone()
}

fn field<'a>(event: &'a Event, label: &str) -> &'a str {
    event.ked[label].as_str().unwrap()
}

fn block(event: &Event, label: &str) -> Sad {
    map(event.ked[label].clone())
}

/// An identifier with one key, `signer(base + k)`, and what its controller knows of its log.
struct Party {
    base: u8,
    k: u8,
    pre: String,
    sn: u128,
    prior: String,
    /// The latest establishment event: its sequence number and digest.
    est: (u128, String),
}

impl Party {
    fn new(base: u8, log: &mut Log) -> Self {
        let icp = incept(&Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        ))
        .unwrap();
        let signature = signer(base).sign_indexed(&icp.raw, 0);
        let party = Self {
            base,
            k: 0,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            est: (0, icp.said().into()),
        };
        assert_eq!(
            log.process(Message::new(icp, vec![signature])).unwrap(),
            Outcome::Accepted
        );
        party
    }

    fn key(&self) -> Signer {
        signer(self.base + self.k)
    }

    fn rotate(&mut self, log: &mut Log) {
        let next = signer(self.base + self.k + 1);
        let rot = rotate(&Rotation {
            pre: self.pre.clone(),
            sn: self.sn + 1,
            prior: self.prior.clone(),
            keys: vec![next.public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&signer(self.base + self.k + 2).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        let signature = next.sign_indexed(&rot.raw, 0);
        self.k += 1;
        self.sn += 1;
        self.prior = rot.said().into();
        self.est = (self.sn, rot.said().into());
        assert_eq!(
            log.process(Message::new(rot, vec![signature])).unwrap(),
            Outcome::Accepted
        );
    }

    /// An interaction that anchors `data`; its sequence number.
    fn anchor(&mut self, data: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        let signature = self.key().sign_indexed(&ixn.raw, 0);
        self.sn += 1;
        self.prior = ixn.said().into();
        assert_eq!(
            log.process(Message::new(ixn, vec![signature])).unwrap(),
            Outcome::Accepted
        );
        self.sn
    }

    fn heading<'a>(&'a self, dt: &'a str, route: &'a str) -> Heading<'a> {
        Heading {
            sender: &self.pre,
            dt,
            route,
        }
    }

    /// The message with this party's signature and a reference to the keys that made it.
    fn sign(&self, event: Event) -> Message {
        let signature = self.key().sign_indexed(&event.raw, 0);
        let mut message = Message::new(event, vec![]);
        message.endorse(self.pre.clone(), Some(self.est.clone()), vec![signature]);
        message
    }
}

fn by(checked: Checked) -> Vec<Author> {
    match checked {
        Checked::By(authors) => authors,
        Checked::Waits(reason) => panic!("waits: {reason}"),
    }
}

/// Makes a message again from its own fields, in the format given.
fn again(event: &Event, format: Format) -> Event {
    let heading = Heading {
        sender: event.ked.get("i").and_then(Value::as_str).unwrap_or(""),
        dt: field(event, "dt"),
        route: field(event, "r"),
    };
    match event.ilk() {
        "qry" => routed::query(heading, field(event, "rr"), block(event, "q"), format),
        "pro" => routed::prod(heading, field(event, "rr"), block(event, "q"), format),
        "rpy" => routed::reply(heading, block(event, "a"), format),
        "bar" => routed::bare(heading, block(event, "a"), format),
        "xip" => routed::exchange_incept(
            heading,
            field(event, "ri"),
            field(event, "u"),
            block(event, "q"),
            block(event, "a"),
            format,
        ),
        "exn" => routed::exchange(
            heading,
            field(event, "ri"),
            Some((field(event, "x"), field(event, "p"))),
            block(event, "q"),
            block(event, "a"),
            format,
        ),
        other => panic!("{other}"),
    }
    .unwrap()
}

#[test]
fn the_specifications_routed_messages_read_and_are_made_again() {
    let v = vectors();
    for ilk in ["qry", "rpy", "pro", "bar", "xip", "exn"] {
        let text = v["json"][ilk].as_str().unwrap();
        let read = Event::parse(text).unwrap();
        assert_eq!(read.ilk(), ilk);
        assert_eq!(
            again(&read, Format::v2(Kind::Json)).raw,
            text.as_bytes(),
            "{ilk}"
        );

        let native = v["native"][ilk].as_str().unwrap();
        let read = Event::from_bytes(Kind::Cesr, native.as_bytes()).unwrap();
        assert_eq!(read.ilk(), ilk);
        assert_eq!(
            String::from_utf8(again(&read, Format::v2(Kind::Cesr)).raw).unwrap(),
            native,
            "{ilk}"
        );
        // One message in CBOR and MessagePack reads back the same.
        for kind in [Kind::Cbor, Kind::Mgpk] {
            let made = again(&read, Format::v2(kind));
            assert_eq!(Event::from_bytes(kind, &made.raw).unwrap(), made);
        }
    }

    // The two classes are told apart by type alone.
    assert_eq!(routed::class("qry"), Some(Class::Public));
    assert_eq!(routed::class("exn"), Some(Class::Public));
    assert_eq!(routed::class("pro"), Some(Class::Sealed));
    assert_eq!(routed::class("bar"), Some(Class::Sealed));
    assert_eq!(routed::class("icp"), None);

    // A field added, missing or out of place is refused, as is a date and time in another form.
    let reply = Event::parse(v["json"]["rpy"].as_str().unwrap()).unwrap();
    let remade = |change: &dyn Fn(&mut Sad)| {
        let mut sad = reply.ked.clone();
        change(&mut sad);
        Event::from_sad(said::saidify(&sad, &["d"]).unwrap())
    };
    assert!(remade(&|_| {}).is_ok());
    assert!(remade(&|sad| {
        sad.insert("rr".into(), json!("/back"));
    })
    .unwrap_err()
    .to_string()
    .contains("in that order"));
    assert!(remade(&|sad| {
        sad.shift_remove("a");
    })
    .is_err());
    assert!(remade(&|sad| {
        sad.insert("dt".into(), json!("2020-08-21T17:52:00Z"));
    })
    .unwrap_err()
    .to_string()
    .contains("date and time"));
    assert!(remade(&|sad| {
        sad.insert("a".into(), json!("text"));
    })
    .unwrap_err()
    .to_string()
    .contains("field map"));

    // An exchange inception needs a nonce of 128 bits; an exchange names its transaction and
    // the message before it, or neither.
    let xip = Event::parse(v["json"]["xip"].as_str().unwrap()).unwrap();
    let mut sad = xip.ked.clone();
    sad.insert("u".into(), json!("guess"));
    assert!(Event::from_sad(said::saidify(&sad, &["d"]).unwrap())
        .unwrap_err()
        .to_string()
        .contains("128 bits"));
    let exn = Event::parse(v["json"]["exn"].as_str().unwrap()).unwrap();
    let mut sad = exn.ked.clone();
    sad.insert("p".into(), json!(""));
    assert!(Event::from_sad(said::saidify(&sad, &["d"]).unwrap())
        .unwrap_err()
        .to_string()
        .contains("or neither"));
    // The exchange example names the inception example as its transaction and its prior.
    assert_eq!(field(&exn, "x"), xip.said());
    assert_eq!(field(&exn, "p"), xip.said());
}

#[test]
fn a_route_and_a_date_take_their_native_forms() {
    assert_eq!(native::route("/ipex/offer").unwrap(), "4AADA-ipex-offer");
    assert_eq!(native::route("/oobi").unwrap(), "6AACAAA-oobi");
    assert_eq!(native::route("").unwrap(), "1AAP");
    // A route with a dash of its own, or another character, is written as bytes.
    for route in [
        "/end/role-add",
        "/a b",
        "/oobi/EPR7FWsN3tOM8PqfMap2FRfF4MFQ4v3ZXjBUcMVtvhmB",
        "Alog",
        "log",
    ] {
        let written = native::route(route).unwrap();
        let (p, used) = openkeri::cesr::Primitive::parse_text(&written).unwrap();
        assert_eq!(used, written.len());
        assert_eq!(native::route_of(&p).unwrap(), route, "{written}");
    }
    assert!(native::route("/end/role-add")
        .unwrap()
        .starts_with(['4', '5', '6']));
    assert!(native::route("/end/role-add").unwrap()[1..].starts_with('B'));
    assert_eq!(
        openkeri::cesr::datetime("2020-08-22T17:50:09.988921+00:00").unwrap(),
        "1AAG2020-08-22T17c50c09d988921p00c00"
    );
    // Two dates with different offsets compare as instants.
    let a = openkeri::cesr::instant("2026-12-06T10:00:00.000000+00:00").unwrap();
    let b = openkeri::cesr::instant("2026-12-06T12:00:00.000001+02:00").unwrap();
    assert_eq!(b - a, 1);
    assert_eq!(
        openkeri::cesr::instant("1970-01-02T00:00:00.000000+00:00").unwrap(),
        86_400_000_000
    );
}

#[test]
fn keripys_version_1_messages_read_and_verify() {
    let v = vectors();
    let text = v["keripy_query"].as_str().unwrap();
    let mut parsed = Message::parse_stream(text).unwrap();
    assert_eq!(parsed.len(), 1);
    let query = parsed.remove(0);
    assert_eq!(query.encode().unwrap(), text);
    assert_eq!(query.event.ilk(), "qry");
    assert_eq!(query.endorsements.len(), 1);
    assert_eq!(query.endorsements[0].at, None);

    // The same query, made here.
    let made = routed::query(
        Heading {
            sender: "",
            dt: field(&query.event, "dt"),
            route: "log",
        },
        "",
        block(&query.event, "q"),
        Format::V1,
    )
    .unwrap();
    assert_eq!(made.raw, query.event.raw);

    // keripy's test attaches the signature it made on the inception, to show the format, so
    // the signer is found and the signature is not one on the query.
    let logs: Value = serde_json::from_str(include_str!("vectors/keripy_messages.json")).unwrap();
    let mut log = Log::new();
    assert!(matches!(
        routed::authenticate(&query, &log).unwrap(),
        Checked::Waits(_)
    ));
    let icp = Message::parse_stream(logs["messagize"][0].as_str().unwrap())
        .unwrap()
        .remove(0);
    let signer_pre = icp.event.pre().to_string();
    assert_eq!(query.endorsements[0].pre, signer_pre);
    assert_eq!(query.endorsements[0].signatures, icp.signatures);
    log.process(Message::new(icp.event.clone(), icp.signatures.clone()))
        .unwrap();
    assert!(routed::authenticate(&query, &log)
        .unwrap_err()
        .to_string()
        .contains("does not verify"));

    // The same form with a signature on the query itself verifies, under the latest keys.
    let a = Party::new(10, &mut log);
    let mut own = Message::new(made.clone(), vec![]);
    own.endorse(
        a.pre.clone(),
        None,
        vec![a.key().sign_indexed(&made.raw, 0)],
    );
    let text = own.encode().unwrap();
    assert!(text.contains(&format!("-HAB{}-AAB", a.pre)));
    let read = Message::parse_stream(&text).unwrap().remove(0);
    let authors = by(routed::authenticate(&read, &log).unwrap());
    assert_eq!(authors[0].pre, a.pre);
    assert_eq!(authors[0].at, Some(a.est.clone()));

    // keripy's version 1 exchange has its own fields.
    let exn = routed::exchange_with(
        Heading {
            sender: &signer_pre,
            dt: T0,
            route: "/challenge/response",
        },
        "",
        None,
        Sad::new(),
        map(json!({ "words": ["a", "b"] })),
        Sad::new(),
        Format::V1,
    )
    .unwrap();
    assert_eq!(
        exn.ked.keys().map(String::as_str).collect::<Vec<_>>(),
        ["v", "t", "d", "i", "rp", "p", "dt", "r", "q", "a", "e"]
    );
    assert_eq!(Event::parse(&exn.text()).unwrap(), exn);
}

#[test]
fn a_message_is_believed_as_far_as_its_signatures() {
    let mut log = Log::new();
    let mut a = Party::new(10, &mut log);
    let b = Party::new(20, &mut log);
    let v2 = Format::v2(Kind::Json);
    let reply = routed::reply(a.heading(T0, "/news"), map(json!({ "said": "it" })), v2).unwrap();

    // Signed with a reference to the establishment event whose keys signed.
    let signed = a.sign(reply.clone());
    let authors = by(routed::authenticate(&signed, &log).unwrap());
    assert_eq!(
        authors,
        [Author {
            pre: a.pre.clone(),
            at: Some(a.est.clone()),
            anchored: None
        }]
    );
    // It reads back from its bytes with the reference.
    let read = Message::parse_bytes(&signed.encode_bytes().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!(read, signed);

    // After a rotation, the reference still names the keys that signed, and it verifies.
    let old = (a.key(), a.est.clone());
    a.rotate(&mut log);
    assert!(routed::authenticate(&signed, &log).is_ok());
    // With the signer alone named, the latest keys are meant, and the old key fails.
    let mut last = Message::new(reply.clone(), vec![]);
    last.endorse(a.pre.clone(), None, vec![old.0.sign_indexed(&reply.raw, 0)]);
    assert!(routed::authenticate(&last, &log)
        .unwrap_err()
        .to_string()
        .contains("does not verify"));
    let mut last = Message::new(reply.clone(), vec![]);
    last.endorse(
        a.pre.clone(),
        None,
        vec![a.key().sign_indexed(&reply.raw, 0)],
    );
    assert_eq!(
        by(routed::authenticate(&last, &log).unwrap())[0].at,
        Some(a.est.clone())
    );
    // With no reference at all, the signatures are the sender's, under its latest keys.
    let bare = Message::new(reply.clone(), vec![a.key().sign_indexed(&reply.raw, 0)]);
    assert_eq!(by(routed::authenticate(&bare, &log).unwrap())[0].pre, a.pre);

    // A reference to an event that is not the establishment event the log holds is refused.
    let mut wrong = Message::new(reply.clone(), vec![]);
    wrong.endorse(
        a.pre.clone(),
        Some((0, a.est.1.clone())),
        vec![old.0.sign_indexed(&reply.raw, 0)],
    );
    assert!(routed::authenticate(&wrong, &log).is_err());

    // No signature: dropped. Signed by another and not by its sender: refused.
    assert!(
        routed::authenticate(&Message::new(reply.clone(), vec![]), &log)
            .unwrap_err()
            .to_string()
            .contains("dropped")
    );
    assert!(routed::authenticate(&b.sign(reply.clone()), &log)
        .unwrap_err()
        .to_string()
        .contains("not signed or sealed by it"));
    // Signed by both: both are named.
    let mut both = a.sign(reply.clone());
    both.endorse(
        b.pre.clone(),
        Some(b.est.clone()),
        vec![b.key().sign_indexed(&reply.raw, 0)],
    );
    assert_eq!(by(routed::authenticate(&both, &log).unwrap()).len(), 2);

    // A signer whose log is not held: the message waits.
    let stranger = Party::new(30, &mut Log::new());
    let from_stranger = routed::reply(stranger.heading(T0, "/news"), Sad::new(), v2).unwrap();
    assert!(matches!(
        routed::authenticate(&stranger.sign(from_stranger), &log).unwrap(),
        Checked::Waits(_)
    ));

    // A key that never rotates signs alone, with its key attached; one that can rotate may not.
    let fixed = Signer::from_seed(&[77; 32], false);
    let from_fixed = routed::reply(
        Heading {
            sender: &fixed.public_key(),
            dt: T0,
            route: "/loc/scheme",
        },
        Sad::new(),
        v2,
    )
    .unwrap();
    let mut coupled = Message::new(from_fixed.clone(), vec![]);
    coupled
        .receipts
        .push((fixed.public_key(), fixed.sign(&from_fixed.raw)));
    assert_eq!(
        by(routed::authenticate(&coupled, &log).unwrap()),
        [Author {
            pre: fixed.public_key(),
            at: None,
            anchored: None
        }]
    );
    let mut coupled = Message::new(reply.clone(), vec![]);
    coupled
        .receipts
        .push((a.key().public_key(), a.key().sign(&reply.raw)));
    assert!(routed::authenticate(&coupled, &log)
        .unwrap_err()
        .to_string()
        .contains("can rotate"));

    // A threshold of two: one signature verifies and is not enough.
    let trio: Vec<Signer> = (40..43).map(signer).collect();
    let icp = incept(&Inception {
        keys: trio.iter().map(Signer::public_key).collect(),
        threshold: Threshold::Simple(2),
        ..Inception::single(&trio[0].public_key(), &key_digest(&signer(49).public_key()))
    })
    .unwrap();
    let signatures = vec![
        trio[0].sign_indexed(&icp.raw, 0),
        trio[1].sign_indexed(&icp.raw, 1),
    ];
    log.process(Message::new(icp.clone(), signatures)).unwrap();
    let from_trio = routed::reply(
        Heading {
            sender: icp.pre(),
            dt: T0,
            route: "/news",
        },
        Sad::new(),
        v2,
    )
    .unwrap();
    let one = Message::new(
        from_trio.clone(),
        vec![trio[2].sign_indexed(&from_trio.raw, 2)],
    );
    assert!(routed::authenticate(&one, &log)
        .unwrap_err()
        .to_string()
        .contains("threshold"));
    let two = Message::new(
        from_trio.clone(),
        vec![
            trio[2].sign_indexed(&from_trio.raw, 2),
            trio[0].sign_indexed(&from_trio.raw, 0),
        ],
    );
    assert!(routed::authenticate(&two, &log).is_ok());

    // Sealed in the sender's log in place of a signature.
    let sealed = routed::reply(a.heading(T1, "/news"), map(json!({ "said": "more" })), v2).unwrap();
    let sn = a.anchor(
        vec![
            json!({ "d": "EAU5dUws4ffM9jZjWs0QfXTnhJ1qk2u3IUhBwFVbFnt5" }),
            Seal::digest(sealed.said()).unwrap().to_json(),
        ],
        &mut log,
    );
    let mut message = Message::new(sealed.clone(), vec![]);
    message.seal_source = Some((sn, a.prior.clone()));
    assert_eq!(
        by(routed::authenticate(&message, &log).unwrap()),
        [Author {
            pre: a.pre.clone(),
            at: Some(a.est.clone()),
            anchored: Some((sn, 1))
        }]
    );
    // An event that does not seal it is refused.
    let mut message = Message::new(reply.clone(), vec![]);
    message.seal_source = Some((sn, a.prior.clone()));
    assert!(routed::authenticate(&message, &log)
        .unwrap_err()
        .to_string()
        .contains("does not seal"));
}

#[test]
fn an_exchange_transaction_is_a_chain_between_two_parties() {
    let mut log = Log::new();
    let a = Party::new(10, &mut log);
    let b = Party::new(20, &mut log);
    let c = Party::new(30, &mut log);
    let v2 = Format::v2(Kind::Json);
    let mut held = Exchanges::new();
    let offer = map(json!({ "item": "Rembrant", "price": 300000.0 }));

    // The credential exchange protocol rides on these: the route names the protocol and the step.
    let xip = routed::exchange_incept(
        a.heading(T0, "/ipex/offer"),
        &b.pre,
        NONCE,
        Sad::new(),
        offer.clone(),
        v2,
    )
    .unwrap();
    by(held.accept(&a.sign(xip.clone()), &log).unwrap());
    assert!(held
        .accept(&a.sign(xip.clone()), &log)
        .unwrap_err()
        .to_string()
        .contains("already open"));
    let x = xip.said();

    let agree = routed::exchange(
        b.heading(T1, "/ipex/agree"),
        &a.pre,
        Some((x, x)),
        Sad::new(),
        offer.clone(),
        v2,
    )
    .unwrap();
    // A message that does not follow the latest one is refused, and so is one from a third party.
    let early = routed::exchange(
        a.heading(T2, "/ipex/grant"),
        &b.pre,
        Some((x, agree.said())),
        Sad::new(),
        offer.clone(),
        v2,
    )
    .unwrap();
    assert!(held
        .accept(&a.sign(early.clone()), &log)
        .unwrap_err()
        .to_string()
        .contains("latest message"));
    let outside = routed::exchange(
        c.heading(T1, "/ipex/agree"),
        &a.pre,
        Some((x, x)),
        Sad::new(),
        offer.clone(),
        v2,
    )
    .unwrap();
    assert!(held
        .accept(&c.sign(outside), &log)
        .unwrap_err()
        .to_string()
        .contains("two parties"));
    // An unsigned one never gets that far.
    assert!(held
        .accept(&Message::new(agree.clone(), vec![]), &log)
        .is_err());

    by(held.accept(&b.sign(agree.clone()), &log).unwrap());
    by(held.accept(&a.sign(early.clone()), &log).unwrap());
    let chain: Vec<&str> = held.transaction(x).iter().map(Event::said).collect();
    assert_eq!(chain, [x, agree.said(), early.said()]);
    // A second message after the same one is refused: the order of a transaction is evident.
    let fork = routed::exchange(
        b.heading(T2, "/ipex/spurn"),
        &a.pre,
        Some((x, x)),
        Sad::new(),
        Sad::new(),
        v2,
    )
    .unwrap();
    assert!(held.accept(&b.sign(fork), &log).is_err());

    // A transaction that is not held, and a message that belongs to none.
    let unknown = routed::exchange(
        b.heading(T1, "/ipex/agree"),
        &a.pre,
        Some((agree.said(), agree.said())),
        Sad::new(),
        Sad::new(),
        v2,
    )
    .unwrap();
    assert!(held
        .accept(&b.sign(unknown), &log)
        .unwrap_err()
        .to_string()
        .contains("not held"));
    let alone = routed::exchange(
        b.heading(T1, "/hello"),
        &a.pre,
        None,
        Sad::new(),
        Sad::new(),
        v2,
    )
    .unwrap();
    assert_eq!((field(&alone, "x"), field(&alone, "p")), ("", ""));
    by(held.accept(&b.sign(alone.clone()), &log).unwrap());
    assert!(held.transaction(alone.said()).is_empty());

    // keripy's version 1 chains by the prior message alone.
    let first = routed::exchange(
        a.heading(T0, "/ipex/offer"),
        &b.pre,
        None,
        Sad::new(),
        offer.clone(),
        Format::V1,
    )
    .unwrap();
    by(held.accept(&a.sign(first.clone()), &log).unwrap());
    let second = routed::exchange(
        b.heading(T1, "/ipex/agree"),
        &a.pre,
        Some(("", first.said())),
        Sad::new(),
        offer,
        Format::V1,
    )
    .unwrap();
    by(held.accept(&b.sign(second.clone()), &log).unwrap());
    assert_eq!(held.transaction(first.said()).len(), 2);
    assert!(held.accept(&b.sign(second), &log).is_err());

    // Stored and opened again, the transactions are the same; without the signers' logs the
    // stored messages do not verify, and the store does not open.
    use openkeri::store::{Memory, Stored};
    let chain = held.transaction(first.said()).to_vec();
    let (_, store) = Stored::new(held, Memory::new()).unwrap().into_parts();
    assert!(!store.is_empty());
    let again = Exchanges::open(&store, &log).unwrap();
    assert_eq!(again.transaction(first.said()), chain);
    assert!(Exchanges::open(&store, &Log::new()).is_err());
}

#[test]
fn sealed_data_is_asked_for_by_prod_and_given_by_bare() {
    let mut log = Log::new();
    let mut a = Party::new(10, &mut log);
    let b = Party::new(20, &mut log);
    let v2 = Format::v2(Kind::Json);
    let data = said::saidify(&map(json!({ "d": "", "u": NONCE, "name": "Ean" })), &["d"]).unwrap();
    assert_eq!(routed::sealed(&data, &a.pre, &log).unwrap(), None);
    let sn = a.anchor(
        vec![Seal::digest(field_of(&data, "d")).unwrap().to_json()],
        &mut log,
    );
    assert_eq!(routed::sealed(&data, &a.pre, &log).unwrap(), Some(sn));
    assert_eq!(routed::sealed(&data, &b.pre, &log).unwrap(), None);
    let mut altered = data.clone();
    altered.insert("name".into(), json!("Eve"));
    assert!(routed::sealed(&altered, &a.pre, &log).is_err());

    // The prod asks; the bare answers with the data, which the asker checks against the log.
    let prod = routed::prod(
        b.heading(T0, "/confidential"),
        "/confidential/process",
        map(json!({ "i": a.pre, "name": true })),
        v2,
    )
    .unwrap();
    by(routed::authenticate(&b.sign(prod), &log).unwrap());
    let bare = routed::bare(a.heading(T1, "/confidential/process"), data.clone(), v2).unwrap();
    by(routed::authenticate(&a.sign(bare.clone()), &log).unwrap());
    assert_eq!(
        routed::sealed(&block(&bare, "a"), routed::sender(&bare), &log).unwrap(),
        Some(sn)
    );

    // A nested block that holds its own digest may travel as that digest.
    let attributes = map(json!({ "about": data, "note": "see the log" }));
    let compact = routed::compact(&attributes).unwrap();
    assert_eq!(compact["about"], data["d"]);
    assert!(routed::holds(&data, compact["about"].as_str().unwrap()));
    assert!(!routed::holds(&altered, compact["about"].as_str().unwrap()));
    let reply = routed::reply(a.heading(T1, "/about"), compact, v2).unwrap();
    assert!(
        reply.raw.len()
            < routed::reply(a.heading(T1, "/about"), attributes, v2)
                .unwrap()
                .raw
                .len()
    );
    assert!(routed::compact(&map(json!({ "about": altered }))).is_err());
}

fn field_of<'a>(sad: &'a Sad, label: &str) -> &'a str {
    sad[label].as_str().unwrap()
}

#[test]
fn a_record_takes_only_a_later_update() {
    let signed = |at: Option<u128>, dt: &str| Basis::Signed { at, dt: dt.into() };
    let update = |said: &str, value: Option<Value>, basis: Basis| Record {
        value,
        said: said.into(),
        basis,
        proof: vec![],
    };
    let mut records = Records::new();
    let take = |records: &mut Records, said: &str, value: Option<Value>, basis: Basis| {
        records
            .update("A", "color", update(said, value, basis))
            .unwrap()
    };
    // No record held: accepted.
    assert_eq!(
        take(&mut records, "1", Some(json!("red")), signed(Some(0), T1)),
        Taken::Accepted
    );
    // The same update again, an older one, and one at the same instant: stale.
    assert!(matches!(
        take(&mut records, "1", Some(json!("red")), signed(Some(0), T1)),
        Taken::Stale(_)
    ));
    assert!(matches!(
        take(&mut records, "2", Some(json!("blue")), signed(Some(0), T0)),
        Taken::Stale(_)
    ));
    assert!(matches!(
        take(&mut records, "3", Some(json!("blue")), signed(Some(0), T1)),
        Taken::Stale(_)
    ));
    assert_eq!(records.value("A", "color").unwrap(), Some(json!("red")));
    // The same key state and a later date: accepted.
    assert_eq!(
        take(&mut records, "4", Some(json!("green")), signed(Some(0), T2)),
        Taken::Accepted
    );
    // A later key state wins whatever its date; an earlier one loses whatever its date.
    assert_eq!(
        take(&mut records, "5", Some(json!("blue")), signed(Some(3), T0)),
        Taken::Accepted
    );
    assert!(matches!(
        take(
            &mut records,
            "6",
            Some(json!("pink")),
            signed(Some(2), "2030-01-01T00:00:00.000000+00:00")
        ),
        Taken::Stale(_)
    ));
    // Nullified, not deleted: the record stays and still orders what comes after.
    assert_eq!(
        take(&mut records, "7", None, signed(Some(3), T1)),
        Taken::Accepted
    );
    assert_eq!(records.value("A", "color").unwrap(), None);
    assert_eq!(records.record("A", "color").unwrap().unwrap().said, "7");
    assert!(matches!(
        take(&mut records, "5", Some(json!("blue")), signed(Some(3), T0)),
        Taken::Stale(_)
    ));
    // Another identifier's record under the same name is another record.
    assert_eq!(
        records
            .update(
                "B",
                "color",
                update("8", Some(json!("gray")), signed(None, T0))
            )
            .unwrap(),
        Taken::Accepted
    );
    assert_eq!(records.all().count(), 2);

    // Sealed updates are ordered by where their seals sit in the log.
    let sealed = |sn: u128, place: usize| Basis::Anchored { sn, place };
    let take = |records: &mut Records, said: &str, basis: Basis| {
        records
            .update("A", "shape", update(said, Some(json!(said)), basis))
            .unwrap()
    };
    assert_eq!(take(&mut records, "a", sealed(4, 1)), Taken::Accepted);
    assert!(matches!(
        take(&mut records, "b", sealed(4, 0)),
        Taken::Stale(_)
    ));
    assert!(matches!(
        take(&mut records, "c", sealed(3, 5)),
        Taken::Stale(_)
    ));
    assert_eq!(take(&mut records, "d", sealed(4, 2)), Taken::Accepted);
    assert_eq!(take(&mut records, "e", sealed(5, 0)), Taken::Accepted);
    // A signed update does not replace a sealed record.
    assert!(matches!(
        take(&mut records, "f", signed(Some(9), T2)),
        Taken::Stale(_)
    ));
    assert!(records
        .update("", "x", update("g", None, sealed(0, 0)))
        .is_err());

    // Stored and opened again, every record is as it was, the nullified ones too.
    use openkeri::store::{Memory, Stored};
    let was: Vec<(String, String, openkeri::bada::Record)> = records
        .all()
        .map(Result::unwrap)
        .map(|(by, name, record)| (by, name, record.into_owned()))
        .collect();
    assert!(was.iter().any(|(_, _, r)| r.value.is_none()));
    let (_, store) = Stored::new(records, Memory::new()).unwrap().into_parts();
    let again = Records::open(&store).unwrap();
    let is: Vec<(String, String, openkeri::bada::Record)> = again
        .all()
        .map(Result::unwrap)
        .map(|(by, name, record)| (by, name, record.into_owned()))
        .collect();
    assert_eq!(is, was);
}

#[test]
fn endpoints_are_authorized_by_signed_replies() {
    let v = vectors();
    let v2 = Format::v2(Kind::Json);
    // The specification's four replies, read and made again byte for byte.
    for name in ["add", "cut", "loc", "loc_nullify"] {
        let text = v["okea"][name].as_str().unwrap();
        let read = Event::parse(text).unwrap();
        let a = block(&read, "a");
        let heading = Heading {
            sender: field(&read, "i"),
            dt: field(&read, "dt"),
            route: "",
        };
        let made = match name {
            "add" | "cut" => Endpoints::role_reply(
                heading,
                field_of(&a, "cid"),
                field_of(&a, "role"),
                field_of(&a, "eid"),
                name == "add",
                v2,
            ),
            _ => Endpoints::location_reply(
                heading,
                field_of(&a, "eid"),
                field_of(&a, "scheme"),
                field_of(&a, "url"),
                v2,
            ),
        }
        .unwrap();
        assert_eq!(made.raw, text.as_bytes(), "{name}");
    }

    let mut log = Log::new();
    let mut c = Party::new(10, &mut log);
    let e = Party::new(20, &mut log);
    let other = Party::new(30, &mut log);
    let mut held = Endpoints::new();
    let role = |c: &Party, dt: &str, allow: bool| {
        c.sign(
            Endpoints::role_reply(c.heading(dt, ""), &c.pre, "watcher", &e.pre, allow, v2).unwrap(),
        )
    };
    let loc = |e: &Party, dt: &str, url: &str| {
        e.sign(Endpoints::location_reply(e.heading(dt, ""), &e.pre, "https", url, v2).unwrap())
    };

    // A role the key state does not name needs the controller's signed reply.
    assert!(held.authorized(&c.pre, "watcher", &log).unwrap().is_empty());
    assert_eq!(
        held.process(&role(&c, T0, true), &log).unwrap(),
        Took::Accepted
    );
    assert_eq!(
        held.authorized(&c.pre, "watcher", &log).unwrap(),
        std::slice::from_ref(&e.pre)
    );
    // The provider is authorized, and has no endpoint until it signs for its own URL.
    assert!(held.endpoints(&c.pre, "watcher", &log).unwrap().is_empty());
    assert_eq!(
        held.process(&loc(&e, T0, "https://example.com/watcher/wes"), &log)
            .unwrap(),
        Took::Accepted
    );
    let found = held.endpoints(&c.pre, "watcher", &log).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (
            found[0].eid.as_str(),
            found[0].scheme.as_str(),
            found[0].url.as_str()
        ),
        (e.pre.as_str(), "https", "https://example.com/watcher/wes")
    );
    assert_eq!(held.roles(&c.pre, &log).unwrap(), ["watcher"]);
    // What proves it can be handed on: the two signed replies, as they arrived.
    let proofs = held.proofs(&c.pre, "watcher", &log).unwrap();
    assert_eq!(proofs.len(), 2);
    let mut second = Endpoints::new();
    for proof in &proofs {
        let message = Message::parse_bytes(proof).unwrap().remove(0);
        assert_eq!(second.process(&message, &log).unwrap(), Took::Accepted);
    }
    assert_eq!(second.endpoints(&c.pre, "watcher", &log).unwrap(), found);

    // A reply about one identifier signed by another is refused. An unsigned one is dropped.
    let forged = Endpoints::role_reply(
        other.heading(T1, ""),
        &c.pre,
        "watcher",
        &other.pre,
        true,
        v2,
    )
    .unwrap();
    assert!(held
        .process(&other.sign(forged), &log)
        .unwrap_err()
        .to_string()
        .contains("not signed by it"));
    let unsigned = Endpoints::location_reply(
        e.heading(T2, ""),
        &e.pre,
        "https",
        "https://evil.example",
        v2,
    )
    .unwrap();
    assert!(held.process(&Message::new(unsigned, vec![]), &log).is_err());

    // A replay of the first reply after a cut changes nothing.
    let first = role(&c, T0, true);
    assert_eq!(
        held.process(&role(&c, T1, false), &log).unwrap(),
        Took::Accepted
    );
    assert!(held.authorized(&c.pre, "watcher", &log).unwrap().is_empty());
    assert!(matches!(
        held.process(&first, &log).unwrap(),
        Took::Stale(_)
    ));
    assert!(held.authorized(&c.pre, "watcher", &log).unwrap().is_empty());
    assert!(held
        .records()
        .record(&c.pre, &format!("end/watcher/{}", e.pre))
        .unwrap()
        .unwrap()
        .value
        .is_none());
    // After a rotation, a reply under the new keys is later whatever its date.
    c.rotate(&mut log);
    assert_eq!(
        held.process(&role(&c, T0, true), &log).unwrap(),
        Took::Accepted
    );
    assert_eq!(held.authorized(&c.pre, "watcher", &log).unwrap().len(), 1);

    // An empty URL withdraws the location; an older reply does not bring it back.
    assert_eq!(
        held.process(&loc(&e, T1, ""), &log).unwrap(),
        Took::Accepted
    );
    assert!(held.endpoints(&c.pre, "watcher", &log).unwrap().is_empty());
    assert!(matches!(
        held.process(&loc(&e, T0, "https://example.com/watcher/wes"), &log)
            .unwrap(),
        Took::Stale(_)
    ));
    assert_eq!(
        held.process(&loc(&e, T2, "https://example.com/watcher/new"), &log)
            .unwrap(),
        Took::Accepted
    );

    // A witness named in the log needs no reply for its role, and still signs for its URL.
    let wit = Signer::from_seed(&[201; 32], false);
    let icp = incept(&Inception {
        witnesses: vec![wit.public_key()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(50).public_key(),
            &key_digest(&signer(51).public_key()),
        )
    })
    .unwrap();
    let mut message = Message::new(icp.clone(), vec![signer(50).sign_indexed(&icp.raw, 0)]);
    message
        .witness_signatures
        .push(wit.sign_indexed(&icp.raw, 0));
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    assert_eq!(
        held.authorized(icp.pre(), "witness", &log).unwrap(),
        [wit.public_key()]
    );
    assert!(held
        .authorized(icp.pre(), "watcher", &log)
        .unwrap()
        .is_empty());
    assert!(held
        .endpoints(icp.pre(), "witness", &log)
        .unwrap()
        .is_empty());
    let location = Endpoints::location_reply(
        Heading {
            sender: &wit.public_key(),
            dt: T0,
            route: "",
        },
        &wit.public_key(),
        "http",
        "http://192.0.2.5:8080/witness/wilma",
        v2,
    )
    .unwrap();
    let mut message = Message::new(location.clone(), vec![]);
    message
        .receipts
        .push((wit.public_key(), wit.sign(&location.raw)));
    assert_eq!(held.process(&message, &log).unwrap(), Took::Accepted);
    assert_eq!(
        held.endpoints(icp.pre(), "witness", &log).unwrap()[0].url,
        "http://192.0.2.5:8080/witness/wilma"
    );
    assert_eq!(held.roles(icp.pre(), &log).unwrap(), ["witness"]);

    // A reply whose signer's log is not held waits.
    let stranger = Party::new(60, &mut Log::new());
    let reply = stranger.sign(
        Endpoints::location_reply(
            stranger.heading(T0, ""),
            &stranger.pre,
            "https",
            "https://example.org",
            v2,
        )
        .unwrap(),
    );
    assert!(matches!(
        held.process(&reply, &log).unwrap(),
        Took::Waits(_)
    ));

    // Stored and opened again, each reply is checked against the log again and gives the same
    // records. Without the signers' logs the store does not open.
    use openkeri::store::{Memory, Stored};
    let was: Vec<(String, String, openkeri::bada::Record)> = held
        .records()
        .all()
        .map(Result::unwrap)
        .map(|(by, name, record)| (by, name, record.into_owned()))
        .collect();
    assert!(!was.is_empty());
    let (_, store) = Stored::new(held, Memory::new()).unwrap().into_parts();
    let again = Endpoints::open(&store, &log).unwrap();
    let is: Vec<(String, String, openkeri::bada::Record)> = again
        .records()
        .all()
        .map(Result::unwrap)
        .map(|(by, name, record)| (by, name, record.into_owned()))
        .collect();
    assert_eq!(is, was);
    assert!(Endpoints::open(&store, &Log::new()).is_err());
}

#[test]
fn an_introduction_is_data_until_it_is_proven() {
    let v = vectors();
    let v2 = Format::v2(Kind::Json);
    const AID: &str = "EPR7FWsN3tOM8PqfMap2FRfF4MFQ4v3ZXjBUcMVtvhmB";
    const WIT: &str = "BGKV6v93ue5L5wsgk75t6j8TcdgABMN9x-eIyPi96J3B";

    // The forms of the specification.
    let pair = Oobi::pair("http://192.0.2.6:8080/oobi", AID).unwrap();
    assert_eq!(
        (pair.id.as_deref(), pair.role, pair.eid),
        (Some(AID), None, None)
    );
    let iurl = Oobi::parse(&format!("http://192.0.2.6:8080/oobi/{AID}")).unwrap();
    assert_eq!(iurl.id.as_deref(), Some(AID));
    let hinted = Oobi::parse(&format!(
        "http://192.0.2.6:8080/oobi/{AID}?role=watcher&name=eve"
    ))
    .unwrap();
    assert_eq!(
        (hinted.role.as_deref(), hinted.name.as_deref()),
        (Some("watcher"), Some("eve"))
    );
    let full = Oobi::parse(&format!("https://example.com/oobi/{AID}/witness/{WIT}")).unwrap();
    assert_eq!(
        (
            full.id.as_deref(),
            full.role.as_deref(),
            full.eid.as_deref()
        ),
        (Some(AID), Some("witness"), Some(WIT))
    );
    let known = Oobi::parse(&format!("https://example.com/.well-known/oobi/{AID}")).unwrap();
    assert!(known.is_well_known() && known.id.as_deref() == Some(AID));
    let blind = Oobi::parse("http://localhost:8080/oobi?role=controller&name=eve").unwrap();
    assert!(blind.is_blind() && blind.role.as_deref() == Some("controller"));
    assert!(Oobi::parse("not a url").is_err());
    assert!(Oobi::parse("http://example.com/oobi/not-an-identifier").is_err());
    assert!(Oobi::pair("http://example.com", "nobody").is_err());

    // An unsigned reply as an introduction: several URLs in one, or one endpoint with its provider.
    let texts: Vec<&str> = v["oobi_replies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    let many = Event::parse(texts[0]).unwrap();
    let read = Oobi::from_reply(&many).unwrap();
    assert_eq!(read.len(), 3);
    assert!(read
        .iter()
        .all(|o| o.id.as_deref() == Some(AID) && o.role.as_deref() == Some("witness")));
    let urls: Vec<&str> = read.iter().map(|o| o.url.as_str()).collect();
    let made = Oobi::reply(
        Heading {
            sender: AID,
            dt: field(&many, "dt"),
            route: "",
        },
        AID,
        "witness",
        &urls,
        v2,
    )
    .unwrap();
    assert_eq!(made.raw, texts[0].as_bytes());
    let one = Oobi::from_reply(&Event::parse(texts[1]).unwrap()).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(
        (
            one[0].id.as_deref(),
            one[0].role.as_deref(),
            one[0].eid.as_deref(),
            one[0].url.as_str()
        ),
        (
            Some(AID),
            Some("witness"),
            Some(WIT),
            "https://example.com/witness/wilma"
        )
    );
    assert!(Oobi::from_reply(&Event::parse(v["okea"]["add"].as_str().unwrap()).unwrap()).is_err());

    // An introduction proves nothing. What it names has endpoints only once signed replies
    // arrive and verify, and the endpoint proven may be at another URL than the one introduced.
    let mut log = Log::new();
    let c = Party::new(10, &mut log);
    let e = Party::new(20, &mut log);
    let mut held = Endpoints::new();
    let intro = Oobi::parse(&format!("https://old.example.com/oobi/{}/agent", c.pre)).unwrap();
    assert!(intro.proven(&held, &log).unwrap().is_empty());
    held.process(
        &c.sign(
            Endpoints::role_reply(c.heading(T0, ""), &c.pre, "agent", &e.pre, true, v2).unwrap(),
        ),
        &log,
    )
    .unwrap();
    assert!(intro.proven(&held, &log).unwrap().is_empty());
    held.process(
        &e.sign(
            Endpoints::location_reply(
                e.heading(T0, ""),
                &e.pre,
                "https",
                "https://new.example.com/agent",
                v2,
            )
            .unwrap(),
        ),
        &log,
    )
    .unwrap();
    let proven = intro.proven(&held, &log).unwrap();
    assert_eq!(proven.len(), 1);
    assert_eq!(proven[0].url, "https://new.example.com/agent");
    assert_ne!(proven[0].url, intro.url);
    // In another role nothing is proven; with no role hinted, every role is looked in.
    assert!(
        Oobi::parse(&format!("https://x.example/oobi/{}/witness", c.pre))
            .unwrap()
            .proven(&held, &log)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        Oobi::parse(&format!("https://x.example/oobi/{}", c.pre))
            .unwrap()
            .proven(&held, &log)
            .unwrap()
            .len(),
        1
    );
    // An introduction of the provider itself is proven by its own location.
    assert_eq!(
        Oobi::parse(&format!("https://x.example/oobi/{}", e.pre))
            .unwrap()
            .proven(&held, &log)
            .unwrap()
            .len(),
        1
    );
    assert!(blind.proven(&held, &log).unwrap().is_empty());

    // The same identifier at well-known URLs in namespaces under separate control: the target
    // that enough of them agree on.
    let answers = [
        "https://a.example/w",
        "https://b.example/w",
        "https://a.example/w",
    ];
    assert_eq!(endpoint::agreed(&answers, 2), Some("https://a.example/w"));
    assert_eq!(endpoint::agreed(&answers, 3), None);
    assert_eq!(endpoint::agreed(&answers, 0), None);

    // Data named by its digest is verified by computing the digest again.
    let data = said::saidify(
        &map(json!({ "d": "", "l": "Issuer provides this ACDC on an AS IS basis." })),
        &["d"],
    )
    .unwrap();
    let said_ = field_of(&data, "d");
    let uri = endpoint::sad_uri(said_).unwrap();
    assert_eq!(uri, format!("sad:{said_}"));
    assert_eq!(endpoint::said_of(&uri), Some(said_));
    let url = format!("https://example.com/oobi/{said_}");
    assert_eq!(Oobi::parse(&url).unwrap().id.as_deref(), Some(said_));
    endpoint::fetched(&uri, &data).unwrap();
    endpoint::fetched(&url, &data).unwrap();
    let mut altered = data.clone();
    altered.insert("l".into(), json!("Anything goes."));
    assert!(endpoint::fetched(&uri, &altered).is_err());
    assert!(endpoint::fetched("sad:EAU5dUws4ffM9jZjWs0QfXTnhJ1qk2u3IUhBwFVbFnt5", &data).is_err());

    // A schema is fetched the same way, and a schema may refer to another by such a URL.
    let inner = schema::saidify(&map(
        json!({ "$id": "", "$schema": schema::DIALECT, "type": "string", "minLength": 2 }),
    ))
    .unwrap();
    let inner_said = schema::said(&inner).unwrap().to_string();
    endpoint::fetched(&format!("https://example.com/oobi/{inner_said}"), &inner).unwrap();
    let outer = schema::saidify(&map(json!({
        "$id": "",
        "$schema": schema::DIALECT,
        "type": "object",
        "properties": { "name": { "$ref": format!("https://example.com/oobi/{inner_said}") } },
    })))
    .unwrap();
    let resolve = |said: &str| (said == inner_said).then(|| Value::Object(inner.clone()));
    assert!(
        schema::validate_value(&outer, &json!({ "name": "Ean" }), &resolve)
            .unwrap()
            .is_empty()
    );
    assert!(
        !schema::validate_value(&outer, &json!({ "name": "E" }), &resolve)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_key_state_notice_matches_keripy_and_is_checked_against_a_log() {
    let v = vectors();
    let text = v["keripy_key_state"].as_str().unwrap();
    let sad: Sad = serde_json::from_str(text).unwrap();
    let read = Notice::from_sad(&sad).unwrap();
    assert_eq!(
        (
            read.sn,
            read.first_seen,
            read.ilk.as_str(),
            read.backer_threshold
        ),
        (4, 4, "ixn", 2)
    );
    assert_eq!(read.establishment.0, 3);
    assert_eq!(read.delegator, None);
    // The vector opens with a version string, as keripy wrote the record before 1.3. It is
    // written back as keripy 1.3.6 writes it, with the version as two numbers.
    let mut written = sad.clone();
    written.shift_remove("v");
    written.shift_insert(0, "vn".into(), json!([1, 0]));
    assert_eq!(read.to_sad().unwrap(), written);
    // A record a keripy 1.3.6 witness gave, in the `keripy` job of CI, is written back as it
    // came.
    let given = r#"{"vn":[1,0],"i":"EN2IWjHH-XKtnB10vQXMcVEzAZBgietjFHjrxk0zXCnV","s":"2","p":"EIM4KQ7yg4zD28aNgC9PEUvo1I2voOJQ7yYHoDjJIX_S","d":"EHZdptmTp9Xjpc7l-6SclvwZlq3vI-qxhk1kRJlSc6O_","f":"2","dt":"2026-12-07T18:39:22.227573+00:00","et":"rot","kt":"1","k":["DIE5dw6ofRdfVqNUZsNMfszLjYqRtO43ol32D1uPybOU"],"nt":"1","n":["EPFVfkiup3gnZfie_uvzwqom55GaRhNBKiXQhd3JGTGV"],"bt":"1","b":["BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha"],"c":[],"ee":{"s":"2","d":"EHZdptmTp9Xjpc7l-6SclvwZlq3vI-qxhk1kRJlSc6O_","br":[],"ba":[]},"di":""}"#;
    let record: Sad = serde_json::from_str(given).unwrap();
    let recent = Notice::from_sad(&record).unwrap();
    assert_eq!((recent.sn, recent.ilk.as_str()), (2, "rot"));
    assert_eq!(said::serialize(&recent.to_sad().unwrap()), given);
    let mut unversioned = record.clone();
    unversioned.shift_remove("vn");
    assert!(Notice::from_sad(&unversioned).is_err());
    let mut shuffled = sad.clone();
    let di = shuffled.shift_remove("di").unwrap();
    shuffled.shift_insert(1, "di".into(), di);
    assert!(Notice::from_sad(&shuffled).is_err());

    let mut log = Log::new();
    let mut a = Party::new(10, &mut log);
    a.rotate(&mut log);
    a.anchor(vec![], &mut log);
    let made = Notice::of(&log.kel(&a.pre).unwrap(), T0).unwrap();
    assert_eq!(
        (made.sn, made.ilk.as_str(), made.establishment.0),
        (2, "ixn", 1)
    );
    assert_eq!(made.establishment.1, a.est.1);
    assert_eq!(made.keys, [a.key().public_key()]);
    assert_eq!(Notice::from_sad(&made.to_sad().unwrap()).unwrap(), made);
    assert_eq!(notice::compare(&made, &log).unwrap(), Standing::Same);

    // It travels in a signed reply, and is believed as far as its signer.
    let b = Party::new(20, &mut log);
    let reply = made.reply(b.heading(T0, ""), Format::V1).unwrap();
    assert_eq!(field(&reply, "r"), format!("/ksn/{}", b.pre));
    by(routed::authenticate(&b.sign(reply.clone()), &log).unwrap());
    assert_eq!(Notice::in_reply(&reply).unwrap(), made);

    // Against a log that has moved on, one that is behind, and one that disagrees.
    a.anchor(vec![], &mut log);
    assert_eq!(notice::compare(&made, &log).unwrap(), Standing::Behind);
    assert_eq!(
        notice::compare(&made, &Log::new()).unwrap(),
        Standing::Ahead
    );
    let ahead = Notice {
        sn: 9,
        ..made.clone()
    };
    assert_eq!(notice::compare(&ahead, &log).unwrap(), Standing::Ahead);
    let other = Notice {
        said: a.est.1.clone(),
        ..made.clone()
    };
    assert_eq!(notice::compare(&other, &log).unwrap(), Standing::Conflicts);
    let latest = Notice::of(&log.kel(&a.pre).unwrap(), T0).unwrap();
    let lying = Notice {
        keys: vec![b.key().public_key()],
        ..latest
    };
    assert_eq!(notice::compare(&lying, &log).unwrap(), Standing::Conflicts);
}

#[test]
fn signatures_on_a_part_of_a_message_move_with_the_part() {
    let mut log = Log::new();
    let a = Party::new(10, &mut log);
    let b = Party::new(20, &mut log);
    for format in [Format::v2(Kind::Json), Format::V1] {
        // B signs a message of its own.
        let inner = routed::reply(
            b.heading(T0, "/offer"),
            map(json!({ "price": 300000.0 })),
            format,
        )
        .unwrap();
        let mut signed = Pathed::new("-");
        signed.endorsements.push(Endorsement {
            pre: b.pre.clone(),
            at: Some(b.est.clone()),
            signatures: vec![b.key().sign_indexed(&inner.raw, 0)],
        });
        assert_eq!(signed.part(&inner).unwrap(), inner.raw);
        by(routed::authenticate_part(&inner, &signed, &log).unwrap());

        // A carries it inside a message of its own. B's signatures go along: only the path changes.
        let label = if format.version == 2 { "a" } else { "e" };
        let embedded = map(json!({ "offer": inner.ked }));
        let outer = match format.version {
            2 => routed::exchange(
                a.heading(T1, "/forward"),
                &b.pre,
                None,
                Sad::new(),
                embedded,
                format,
            ),
            _ => routed::exchange_with(
                a.heading(T1, "/forward"),
                &b.pre,
                None,
                Sad::new(),
                Sad::new(),
                embedded,
                format,
            ),
        }
        .unwrap();
        let moved = signed.under(&format!("-{label}-offer"));
        assert_eq!(moved.path, format!("-{label}-offer"));
        assert_eq!(moved.signatures, signed.signatures);
        assert_eq!(moved.part(&outer).unwrap(), inner.raw);
        let mut message = a.sign(outer.clone());
        message.pathed.push(moved.clone());
        // Both sets verify: A's on the whole, B's on its part.
        by(routed::authenticate(&message, &log).unwrap());
        let authors = by(routed::authenticate_part(&outer, &message.pathed[0], &log).unwrap());
        assert_eq!(authors[0].pre, b.pre);

        // The message with its pathed signatures reads back from its bytes.
        let bytes = message.encode_bytes().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(if format.version == 2 { "-P" } else { "-L" }));
        let read = Message::parse_bytes(&bytes).unwrap().remove(0);
        assert_eq!(read, message);

        // Pointed at another part, the signatures do not verify; at nothing, they are refused.
        let elsewhere = Pathed {
            path: "-q".into(),
            ..moved.clone()
        };
        assert!(routed::authenticate_part(&outer, &elsewhere, &log).is_err());
        let nowhere = Pathed {
            path: "-a-missing".into(),
            ..moved.clone()
        };
        assert!(routed::authenticate_part(&outer, &nowhere, &log).is_err());
    }
    // Several signed parts go under one message, and a path moves under a root or to the top.
    assert_eq!(Pathed::new("-").under("-").path, "-");
    assert_eq!(Pathed::new("-d").under("-").path, "-d");
    assert_eq!(Pathed::new("-0").under("-a-list").path, "-a-list-0");
}

#[test]
fn a_message_inside_a_group_is_enclosed() {
    let mut log = Log::new();
    let a = Party::new(10, &mut log);
    let json = a.sign(
        routed::reply(
            a.heading(T0, "/news"),
            map(json!({ "n": 1 })),
            Format::v2(Kind::Json),
        )
        .unwrap(),
    );
    let cbor = a.sign(
        routed::reply(
            a.heading(T1, "/news"),
            map(json!({ "n": 2 })),
            Format::v2(Kind::Cbor),
        )
        .unwrap(),
    );
    let native = a.sign(
        routed::reply(
            a.heading(T2, "/news"),
            map(json!({ "n": 3 })),
            Format::v2(Kind::Cesr),
        )
        .unwrap(),
    );
    // A message that is not native goes inside a group as one primitive under `-H`.
    let enclosed = json.enclosed().unwrap();
    assert!(enclosed.starts_with("-H"));
    assert!(cbor.enclosed().unwrap().starts_with("-H"));
    assert!(native.enclosed().unwrap().starts_with("-F"));
    // Three messages in one stream of text, each lifted out with its attachments.
    let stream = format!(
        "{}{}{}{}",
        Counter::genus_version(2, 0).unwrap().text().unwrap(),
        enclosed,
        cbor.enclosed().unwrap(),
        native.enclosed().unwrap()
    );
    assert!(stream.is_ascii());
    let read = Message::parse_bytes(stream.as_bytes()).unwrap();
    assert_eq!(read, [json, cbor, native]);
    for message in &read {
        by(routed::authenticate(message, &log).unwrap());
    }
    // A primitive that does not hold one whole message is refused.
    let broken = format!(
        "{}-HAB4BABAAAA",
        Counter::genus_version(2, 0).unwrap().text().unwrap()
    );
    assert!(Message::parse_bytes(broken.as_bytes()).is_err());
}

/// A watcher holds a record for each identifier it was ever asked to follow, and is asked
/// for more as controllers come and go (the load of test plan 5.1). A write after one update
/// writes that record, and costs what changed, not every record held.
#[test]
fn a_write_after_one_update_of_many_records_costs_what_changed() {
    use openkeri::store::{Change, Persist, Saved};
    use std::time::{Duration, Instant};

    let record = |n: usize| Record {
        value: Some(json!({ "oobi": format!("http://witness.example/oobi/E{n}") })),
        said: format!("E{n:043}"),
        basis: Basis::Signed {
            at: Some(0),
            dt: T0.into(),
        },
        proof: vec![7; 300],
    };
    let mut records = Records::new();
    let mut saved = Saved::default();
    for n in 0..20_000 {
        let name = format!("watch/EWatcher/E{n}");
        assert_eq!(
            records.update("EBy", &name, record(n)).unwrap(),
            Taken::Accepted
        );
    }
    assert_eq!(records.changes(&mut saved).unwrap().len(), 20_000);
    assert!(records.changes(&mut saved).unwrap().is_empty());

    let started = Instant::now();
    let name = "watch/EWatcher/ENew";
    assert_eq!(
        records.update("EBy", name, record(20_000)).unwrap(),
        Taken::Accepted
    );
    let changes = records.changes(&mut saved).unwrap();
    let took = started.elapsed();
    assert_eq!(changes.len(), 1);
    assert!(
        matches!(&changes[0], Change::Put { key, .. } if key.ends_with(name.as_bytes())),
        "{changes:?}"
    );
    // Writing every record again, as each write did, took seconds here.
    assert!(took < Duration::from_millis(500), "{took:?}");
}

/// The tables a state machine gives whole each time: one put for what changed and one delete
/// for what went, found without comparing each record with every other.
#[test]
fn a_table_given_whole_is_compared_in_one_pass() {
    use openkeri::store::{Change, Saved};
    use std::time::{Duration, Instant};

    let table = |n: usize| -> Vec<(Vec<u8>, Vec<u8>)> {
        (0..n)
            .map(|i| (format!("k{i:06}").into_bytes(), vec![1u8; 8]))
            .collect()
    };
    let mut saved = Saved::default();
    assert_eq!(saved.diff("t", table(30_000)).len(), 30_000);
    let mut next = table(30_000);
    next[7].1 = vec![2u8; 8];
    next.pop();
    let started = Instant::now();
    let changes = saved.diff("t", next);
    let took = started.elapsed();
    assert_eq!(changes.len(), 2);
    assert!(changes
        .iter()
        .any(|c| matches!(c, Change::Delete { key, .. } if key == b"k029999")));
    assert!(took < Duration::from_millis(1500), "{took:?}");
}
