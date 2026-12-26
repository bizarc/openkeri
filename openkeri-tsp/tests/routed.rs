//! Routed messages: a relationship formed over a path of two intermediaries and answered
//! over the reply path, messages both ways, a nested relationship hidden from the
//! intermediaries, one intermediary for both ends, and a refusal for each rule of the source,
//! the intermediary and the destination.

mod common;

use common::{bytes, group, head, hpke, party, sender, signed, Party};
use openkeri::cipher;
use openkeri_tsp::{
    invite_routed, peer, route, seal, sign, Event, Forward, Keys, Memory, Message, Nested, Path,
    Relationships, Sender, State, Suite, Table, Vid, MAX_HOPS,
};

type Ends = Table<Memory>;

fn refused<T: std::fmt::Debug>(result: openkeri_tsp::Result<T>, why: &str) {
    let error = result.expect_err(why).0;
    assert!(error.contains(why), "refused for: {error}\nexpected: {why}");
}

fn as_sender<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let signers = [(0, &party.signer)];
    make(&sender(party, &signers))
}

/// The party's keys under the long form of its `did:peer:4`.
fn long(party: &Party) -> Keys {
    let encryption = cipher::public_from_signing_key(&party.signer.public_key()).unwrap();
    let long = peer::long_form(&party.signer.public_key(), &encryption, "tsp://").unwrap();
    Keys {
        vid: Vid::new(&long).unwrap(),
        ..party.keys.clone()
    }
}

fn introduced<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let keys = long(party);
    let signers = [(0, &party.signer)];
    make(&Sender {
        keys: &keys,
        signers: &signers,
    })
}

fn take(table: &mut Ends, message: &[u8], from: &Party, to: &Party) -> openkeri_tsp::Result<Event> {
    table.receive(&Message::parse(message)?, &from.keys, &to.receiver())
}

fn relate(ours: &mut Ends, a: &Party, theirs: &mut Ends, b: &Party) {
    let message = as_sender(a, |from| {
        ours.invite(from, &b.keys, &[1; 16], 0, Suite::Hpke, &[1; 32])
    })
    .unwrap();
    take(theirs, &message, a, b).unwrap();
    let message = as_sender(b, |from| {
        theirs.accept(from, &a.keys, 0, Suite::Hpke, &[2; 32])
    })
    .unwrap();
    take(ours, &message, b, a).unwrap();
}

fn vids(parties: &[&Party]) -> Vec<Vid> {
    parties.iter().map(|party| party.keys.vid.clone()).collect()
}

/// Two endpoints and their intermediaries, with the neighbour relationships of the text's
/// Figure 2: Alice's `a1` with `p1`, `p0` with `q0`, and `q1` with Bob's `b1`. `a2` and `b2`
/// are the identifiers of the endpoint-to-endpoint relationship.
struct World {
    alice: Ends,
    bob: Ends,
    p: Ends,
    q: Ends,
    a1: Party,
    a2: Party,
    b1: Party,
    b2: Party,
    p0: Party,
    p1: Party,
    q0: Party,
    q1: Party,
}

fn world() -> World {
    let mut world = World {
        alice: Ends::default(),
        bob: Ends::default(),
        p: Ends::default(),
        q: Ends::default(),
        a1: party(1),
        a2: party(2),
        b1: party(3),
        b2: party(4),
        p0: party(10),
        p1: party(11),
        q0: party(20),
        q1: party(21),
    };
    relate(&mut world.alice, &world.a1, &mut world.p, &world.p1);
    relate(&mut world.p, &world.p0, &mut world.q, &world.q0);
    relate(&mut world.q, &world.q1, &mut world.bob, &world.b1);
    world
}

fn forwarded(event: openkeri_tsp::Result<Event>) -> Forward {
    match event.unwrap() {
        Event::Forward(forward) => forward,
        other => panic!("{other:?}"),
    }
}

fn arrived(event: openkeri_tsp::Result<Event>) -> Nested {
    match event.unwrap() {
        Event::Nested(nested) => nested,
        other => panic!("{other:?}"),
    }
}

impl World {
    /// Carries `message`, which Alice sent to `p1`, through P and Q to Bob: what Bob finds
    /// inside it. Neither intermediary's table is changed by it.
    fn deliver_to_bob(&mut self, message: &[u8]) -> Nested {
        let (p, q) = (self.p.records.clone(), self.q.records.clone());
        let forward = forwarded(take(&mut self.p, message, &self.a1, &self.p1));
        assert_eq!(
            (&forward.next, &forward.hops),
            (&self.q0.keys.vid, &vids(&[&self.b1]))
        );
        let message = as_sender(&self.p0, |from| {
            self.p
                .forward(&forward, from, &self.q0.keys, 0, Suite::Hpke, &[31; 32])
        })
        .unwrap();
        let forward = forwarded(take(&mut self.q, &message, &self.p0, &self.q0));
        assert_eq!((&forward.next, &forward.hops), (&self.b1.keys.vid, &vec![]));
        let message = as_sender(&self.q1, |from| {
            self.q
                .forward(&forward, from, &self.b1.keys, 0, Suite::Hpke, &[32; 32])
        })
        .unwrap();
        assert_eq!((&self.p.records, &self.q.records), (&p, &q));
        arrived(take(&mut self.bob, &message, &self.q1, &self.b1))
    }

    /// The way back: `message`, which Bob sent to `q1`, through Q and P to Alice.
    fn deliver_to_alice(&mut self, message: &[u8]) -> Nested {
        let forward = forwarded(take(&mut self.q, message, &self.b1, &self.q1));
        assert_eq!(
            (&forward.next, &forward.hops),
            (&self.p0.keys.vid, &vids(&[&self.a1]))
        );
        let message = as_sender(&self.q0, |from| {
            self.q
                .forward(&forward, from, &self.p0.keys, 0, Suite::Hpke, &[33; 32])
        })
        .unwrap();
        let forward = forwarded(take(&mut self.p, &message, &self.q0, &self.p0));
        let message = as_sender(&self.p1, |from| {
            self.p
                .forward(&forward, from, &self.a1.keys, 0, Suite::Hpke, &[34; 32])
        })
        .unwrap();
        arrived(take(&mut self.alice, &message, &self.p1, &self.a1))
    }

    /// Alice's route to `b2` and Bob's to `a2`, and their relationship formed over them.
    fn related(&mut self) -> String {
        let (a2, b2) = (self.a2.keys.vid.clone(), self.b2.keys.vid.clone());
        let way = vids(&[&self.p1, &self.q0, &self.b1]);
        self.alice
            .set_route(&a2, &b2, &self.a1.keys.vid, &way)
            .unwrap();
        let back = vids(&[&self.p0, &self.a1]);
        let inner = introduced(&self.a2, |from| {
            self.alice.invite_routed(
                from,
                &self.b2.keys,
                &back,
                &[5; 16],
                0,
                Suite::Hpke,
                &[5; 32],
            )
        })
        .unwrap();
        let message = as_sender(&self.a1, |via| {
            self.alice
                .route(&inner, via, &self.p1.keys, 0, Suite::Hpke, &[6; 32])
        })
        .unwrap();
        let nested = self.deliver_to_bob(&message);
        let from = peer::resolve(nested.message().unwrap().sender().as_str()).unwrap();
        let event = self
            .bob
            .receive_nested(&nested, &from, Some(&self.b2.receiver()));
        let Event::Invited { digest, reply_path } = event.unwrap() else {
            panic!("an invite");
        };
        assert_eq!(reply_path, back);
        let way = [vids(&[&self.q1]), reply_path].concat();
        self.bob
            .set_route(&b2, &a2, &self.b1.keys.vid, &way)
            .unwrap();
        let inner = as_sender(&self.b2, |from| {
            self.bob
                .accept(from, &self.a2.keys, 0, Suite::Hpke, &[7; 32])
        })
        .unwrap();
        let message = as_sender(&self.b1, |via| {
            self.bob
                .route(&inner, via, &self.q1.keys, 0, Suite::Hpke, &[8; 32])
        })
        .unwrap();
        let nested = self.deliver_to_alice(&message);
        let event = self
            .alice
            .receive_nested(&nested, &self.b2.keys, Some(&self.a2.receiver()));
        assert!(matches!(event.unwrap(), Event::Accepted { .. }));
        digest
    }
}

fn application(event: openkeri_tsp::Result<Event>) -> Vec<u8> {
    match event.unwrap() {
        Event::Application(bytes) => bytes.to_vec(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_relationship_is_formed_over_a_route_and_answered_over_the_reply_path() {
    let mut w = world();
    let (a2, b2) = (w.a2.keys.vid.clone(), w.b2.keys.vid.clone());

    // Alice has Bob's identifier and the end of the way to it: Q's public identifier, and
    // the one Bob is known to Q by. She puts her own intermediary in front.
    let way = vids(&[&w.p1, &w.q0, &w.b1]);
    let inner = |alice: &mut Ends, back: &[Vid]| {
        introduced(&w.a2, |from| {
            alice.invite_routed(from, &w.b2.keys, back, &[5; 16], 0, Suite::Hpke, &[5; 32])
        })
    };
    // Before a route is set nothing is routed.
    let unset = Ends::default().route(
        &introduced(&w.a2, |from| {
            invite_routed(from, &w.b2.keys, &[], &[5; 16], 0, Suite::Hpke, &[5; 32])
        })
        .unwrap()
        .0,
        &sender(&w.a1, &[(0, &w.a1.signer)]),
        &w.p1.keys,
        0,
        Suite::Hpke,
        &[6; 32],
    );
    refused(unset, "no route is set from");
    w.alice.set_route(&a2, &b2, &w.a1.keys.vid, &way).unwrap();
    let routed = Path::Routed {
        via: w.a1.keys.vid.clone(),
        hops: way.clone(),
    };
    assert_eq!(w.alice.records.path(&a2, &b2).unwrap(), Some(routed));

    // Her invite asks for its accept over the end of the way back: P's public identifier
    // and the one she is known to P by.
    let back = vids(&[&w.p0, &w.a1]);
    let invite = inner(&mut w.alice, &back).unwrap();
    let message = as_sender(&w.a1, |via| {
        w.alice
            .route(&invite, via, &w.p1.keys, 0, Suite::Hpke, &[6; 32])
    })
    .unwrap();
    // To anyone on the way it is a message from a1 to p1, like any other.
    let outside = Message::parse(&message).unwrap();
    assert_eq!(
        (outside.sender(), outside.receiver()),
        (&w.a1.keys.vid, Some(&w.p1.keys.vid))
    );

    // P and Q each take one hop off and send it on; Bob gets it from Q as a nested message.
    let nested = w.deliver_to_bob(&message);
    assert_eq!(nested.outer(), (&w.b1.keys.vid, &w.q1.keys.vid));
    assert_eq!(nested.bytes(), &invite[..]);

    // Bob verifies a2 from the invite itself: nothing comes of Q's having passed it on.
    refused(
        w.bob
            .receive_nested(&nested, &w.q1.keys, Some(&w.b2.receiver())),
        "the message is from",
    );
    let from = peer::resolve(nested.message().unwrap().sender().as_str()).unwrap();
    let event = w
        .bob
        .receive_nested(&nested, &from, Some(&w.b2.receiver()))
        .unwrap();
    let Event::Invited { digest, reply_path } = event else {
        panic!("an invite");
    };
    assert_eq!(reply_path, back);
    assert_eq!(
        w.bob.records.state(&b2, &a2).unwrap(),
        Some(State::Received { digest })
    );
    let asked = Path::Reply { hops: back.clone() };
    assert_eq!(w.bob.records.path(&b2, &a2).unwrap(), Some(asked));

    // His accept goes over that path, with his own intermediary in front. Not before he
    // sets the route.
    let accept = as_sender(&w.b2, |from| {
        w.bob.accept(from, &w.a2.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let early = as_sender(&w.b1, |via| {
        w.bob
            .route(&accept, via, &w.q1.keys, 0, Suite::Hpke, &[8; 32])
    });
    refused(early, "no route is set from");
    // The way back is his own hops and then the path she gave. With none of his own, or
    // from a pair whose invite gave no path, no route is set.
    let own = vids(&[&w.q1]);
    refused(
        w.bob.set_route_back(&b2, &a2, &w.b1.keys.vid, &[]),
        "starts with an intermediary of ours",
    );
    refused(
        w.bob
            .set_route_back(&w.b1.keys.vid, &w.q1.keys.vid, &w.b1.keys.vid, &own),
        "gave a reply path that is still kept",
    );
    let asked = w.bob.records.clone();
    w.bob
        .set_route_back(&b2, &a2, &w.b1.keys.vid, &own)
        .unwrap();
    let way = [own, reply_path].concat();
    let set = Path::Routed {
        via: w.b1.keys.vid.clone(),
        hops: way.clone(),
    };
    assert_eq!(w.bob.records.path(&b2, &a2).unwrap(), Some(set));
    // The route is set, so the reply path is no longer kept apart.
    refused(
        w.bob
            .set_route_back(&b2, &a2, &w.b1.keys.vid, &vids(&[&w.q1])),
        "gave a reply path that is still kept",
    );
    // A hop of his own that the path names again is refused, and the path stays kept.
    let mut again = Ends {
        records: asked.clone(),
    };
    refused(
        again.set_route_back(&b2, &a2, &w.b1.keys.vid, &vids(&[&w.q1, &w.p0])),
        "a route names no identifier twice",
    );
    assert_eq!(again.records, asked);
    let message = as_sender(&w.b1, |via| {
        w.bob
            .route(&accept, via, &w.q1.keys, 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    let nested = w.deliver_to_alice(&message);
    assert_eq!(nested.outer(), (&w.a1.keys.vid, &w.p1.keys.vid));
    let event = w
        .alice
        .receive_nested(&nested, &w.b2.keys, Some(&w.a2.receiver()));
    assert!(matches!(event.unwrap(), Event::Accepted { .. }));
    assert!(matches!(
        w.alice.records.state(&a2, &b2).unwrap(),
        Some(State::Both { .. })
    ));

    // Messages both ways, sealed end to end and, where the source chooses, signed only.
    let sealed = as_sender(&w.a2, |from| {
        w.alice.seal(
            from,
            &w.b2.keys,
            b"over the route",
            0,
            Suite::Hpke,
            &[9; 32],
        )
    })
    .unwrap();
    let clear = as_sender(&w.a2, |from| sign(from, Some(&b2), b"for all to read", 0)).unwrap();
    for (inner, body) in [
        (&sealed, &b"over the route"[..]),
        (&clear, b"for all to read"),
    ] {
        let message = as_sender(&w.a1, |via| {
            w.alice
                .route(inner, via, &w.p1.keys, 0, Suite::Hpke, &[9; 32])
        })
        .unwrap();
        let nested = w.deliver_to_bob(&message);
        let event = w
            .bob
            .receive_nested(&nested, &w.a2.keys, Some(&w.b2.receiver()));
        assert_eq!(application(event), body);
    }
    let inner = as_sender(&w.b2, |from| {
        w.bob
            .seal(from, &w.a2.keys, b"and back", 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let message = as_sender(&w.b1, |via| {
        w.bob
            .route(&inner, via, &w.q1.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let nested = w.deliver_to_alice(&message);
    let event = w
        .alice
        .receive_nested(&nested, &w.b2.keys, Some(&w.a2.receiver()));
    assert_eq!(application(event), b"and back");
}

#[test]
fn a_nested_relationship_over_a_route_is_hidden_from_the_intermediaries() {
    let mut w = world();
    w.related();
    let (a3, b3) = (party(5), party(6));

    // The private pair's invite: signed by a3, inside a message from a2 to b2, inside the
    // routed message. The intermediaries see a2 and b2 and not a3.
    let inner = introduced(&a3, |new| {
        as_sender(&w.a2, |outer| {
            w.alice
                .invite_nested(new, outer, &w.b2.keys, &[5; 16], 0, Suite::Hpke, &[5; 32])
        })
    })
    .unwrap();
    let message = as_sender(&w.a1, |via| {
        w.alice
            .route(&inner, via, &w.p1.keys, 0, Suite::Hpke, &[6; 32])
    })
    .unwrap();
    let first = w.deliver_to_bob(&message);
    let read = first.message().unwrap();
    assert_eq!(
        (read.sender(), read.receiver()),
        (&w.a2.keys.vid, Some(&w.b2.keys.vid))
    );
    let second = arrived(
        w.bob
            .receive_nested(&first, &w.a2.keys, Some(&w.b2.receiver())),
    );
    assert_eq!(second.outer(), (&w.b2.keys.vid, &w.a2.keys.vid));
    let new = peer::resolve(second.message().unwrap().sender().as_str()).unwrap();
    let Event::NestedInvited { digest, new } = w.bob.receive_nested(&second, &new, None).unwrap()
    else {
        panic!("the invite of a nested relationship");
    };
    assert_eq!(new, a3.keys.vid);

    let inner = introduced(&b3, |ours| {
        as_sender(&w.b2, |outer| {
            w.bob.accept_nested(
                &digest,
                ours,
                &new,
                outer,
                &w.a2.keys,
                0,
                Suite::Hpke,
                &[7; 32],
            )
        })
    })
    .unwrap();
    let message = as_sender(&w.b1, |via| {
        w.bob
            .route(&inner, via, &w.q1.keys, 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    let first = w.deliver_to_alice(&message);
    let second = arrived(
        w.alice
            .receive_nested(&first, &w.b2.keys, Some(&w.a2.receiver())),
    );
    let event = w
        .alice
        .receive_nested(&second, &b3.keys, Some(&a3.receiver()));
    assert!(matches!(event.unwrap(), Event::Accepted { .. }));

    // A message of the private pair.
    let inner = as_sender(&a3, |from| {
        w.alice
            .seal(from, &b3.keys, b"private", 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let inner = as_sender(&w.a2, |outer| {
        w.alice
            .nest(&inner, outer, &w.b2.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let message = as_sender(&w.a1, |via| {
        w.alice
            .route(&inner, via, &w.p1.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let first = w.deliver_to_bob(&message);
    let second = arrived(
        w.bob
            .receive_nested(&first, &w.a2.keys, Some(&w.b2.receiver())),
    );
    let event = w
        .bob
        .receive_nested(&second, &a3.keys, Some(&b3.receiver()));
    assert_eq!(application(event), b"private");

    // A nested relationship has no route of its own.
    refused(
        w.alice.set_route(
            &a3.keys.vid,
            &b3.keys.vid,
            &w.a1.keys.vid,
            &vids(&[&w.p1, &w.q0, &w.b1]),
        ),
        "is nested: its messages go inside its outer one",
    );
}

#[test]
fn one_intermediary_serves_both_ends() {
    // Alice and Bob both chose P, which knows Alice as a1 and Bob as b1.
    let (a1, a2, b1, b2) = (party(1), party(2), party(3), party(4));
    let (p1, p2) = (party(11), party(12));
    let (mut alice, mut bob, mut p) = (Ends::default(), Ends::default(), Ends::default());
    relate(&mut alice, &a1, &mut p, &p1);
    relate(&mut p, &p2, &mut bob, &b1);

    alice
        .set_route(&a2.keys.vid, &b2.keys.vid, &a1.keys.vid, &vids(&[&p1, &b1]))
        .unwrap();
    let inner = introduced(&a2, |from| {
        alice.invite(from, &b2.keys, &[5; 16], 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let message = as_sender(&a1, |via| {
        alice.route(&inner, via, &p1.keys, 0, Suite::Hpke, &[6; 32])
    })
    .unwrap();
    let forward = forwarded(take(&mut p, &message, &a1, &p1));
    assert_eq!((&forward.next, &forward.hops), (&b1.keys.vid, &vec![]));
    let message = as_sender(&p2, |from| {
        p.forward(&forward, from, &b1.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let nested = arrived(take(&mut bob, &message, &p2, &b1));
    let event = bob
        .receive_nested(&nested, &long(&a2), Some(&b2.receiver()))
        .unwrap();
    // No reply path was asked for: the way back is Bob's to choose.
    assert!(matches!(event, Event::Invited { reply_path, .. } if reply_path.is_empty()));
    assert_eq!(bob.records.path(&b2.keys.vid, &a2.keys.vid).unwrap(), None);
}

#[test]
fn a_route_is_held_to_its_form_and_to_the_relationship_with_its_first_hop() {
    let mut w = world();
    let (a2, b2) = (w.a2.keys.vid.clone(), w.b2.keys.vid.clone());
    let via = w.a1.keys.vid.clone();
    let held = w.alice.records.clone();

    // An intermediary and the identifier the destination is known by, at the least.
    let short = "a route is an intermediary and the identifier by which the destination is known";
    refused(w.alice.set_route(&a2, &b2, &via, &[]), short);
    refused(w.alice.set_route(&a2, &b2, &via, &vids(&[&w.p1])), short);
    let others = |n: usize| -> Vec<Vid> {
        (0..n)
            .map(|i| party(100 + i as u8).keys.vid.clone())
            .collect()
    };
    let long_way = [vids(&[&w.p1]), others(MAX_HOPS + 1)].concat();
    refused(
        w.alice.set_route(&a2, &b2, &via, &long_way),
        "a route has at most 16 identifiers after the first intermediary",
    );
    let longest = [vids(&[&w.p1]), others(MAX_HOPS)].concat();
    assert!(w.alice.set_route(&a2, &b2, &via, &longest).is_ok());
    w.alice.records = held.clone();
    // The first hop is one that `via` has a relationship with.
    refused(
        w.alice.set_route(&a2, &b2, &via, &vids(&[&w.q0, &w.b1])),
        "has not invited",
    );
    refused(
        w.alice.set_route(&a2, &b2, &a2, &vids(&[&w.p1, &w.b1])),
        "has not invited",
    );
    assert_eq!(w.alice.records, held);

    // A route may come from outside, where nothing vouches for it. One that goes in a
    // circle or back to us is not taken: no identifier twice, none of ours, and the
    // destination nowhere but last.
    for (hops, why) in [
        (
            vids(&[&w.p1, &w.q0, &w.p1, &w.b1]),
            "a route names no identifier twice",
        ),
        (
            vids(&[&w.p1, &w.q0, &w.q0]),
            "a route names no identifier twice",
        ),
        (vids(&[&w.p1, &w.a2, &w.b1]), "which is ours"),
        (vids(&[&w.p1, &w.a1, &w.b1]), "which is ours"),
        (vids(&[&w.p1, &w.b2, &w.b1]), "names it before its end"),
    ] {
        refused(w.alice.set_route(&a2, &b2, &via, &hops), why);
        assert_eq!(w.alice.records, held);
    }
    // The destination may be the last hop: the identifier its intermediary knows it by.
    assert!(w
        .alice
        .set_route(&a2, &b2, &via, &vids(&[&w.p1, &w.q0, &w.b2]))
        .is_ok());
    w.alice.records = held.clone();

    // A routed message goes from the identifier and to the intermediary the route names.
    w.alice
        .set_route(&a2, &b2, &via, &vids(&[&w.p1, &w.q0, &w.b1]))
        .unwrap();
    let inner = introduced(&w.a2, |from| {
        w.alice
            .invite(from, &w.b2.keys, &[5; 16], 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let starts = "starts from";
    let wrong = as_sender(&w.a2, |from| {
        w.alice
            .route(&inner, from, &w.p1.keys, 0, Suite::Hpke, &[6; 32])
    });
    refused(wrong, starts);
    let wrong = as_sender(&w.a1, |from| {
        w.alice
            .route(&inner, from, &w.q0.keys, 0, Suite::Hpke, &[6; 32])
    });
    refused(wrong, starts);
    // What is routed is a whole message that names its destination.
    let nothing = as_sender(&w.a1, |from| {
        w.alice
            .route(b"\xf8\x40\x00", from, &w.p1.keys, 0, Suite::Hpke, &[6; 32])
    });
    assert!(nothing.is_err());
    let to_no_one = as_sender(&w.a2, |from| sign(from, None, b"x", 0)).unwrap();
    let unnamed = as_sender(&w.a1, |from| {
        w.alice
            .route(&to_no_one, from, &w.p1.keys, 0, Suite::Hpke, &[6; 32])
    });
    refused(
        unnamed,
        "names no receiver, so no destination a route is set to",
    );

    // Without a table: a routed message has a hop after its receiver.
    let none = as_sender(&w.a1, |from| {
        route(from, &w.p1.keys, &[], &inner, 0, Suite::Hpke, &[6; 32])
    });
    refused(none, "a routed message has a hop after its receiver");
    let many = vec![w.q0.keys.vid.clone(); MAX_HOPS + 1];
    let too_many = as_sender(&w.a1, |from| {
        route(from, &w.p1.keys, &many, &inner, 0, Suite::Hpke, &[6; 32])
    });
    refused(too_many, "a hop list has at most 16 identifiers");
}

#[test]
fn an_intermediary_sends_on_only_to_a_neighbour_and_keeps_nothing() {
    let mut w = world();
    let inner = as_sender(&w.a2, |from| {
        seal(from, &w.b2.keys, b"end to end", 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let routed = |hops: &[Vid]| {
        as_sender(&w.a1, |from| {
            route(from, &w.p1.keys, hops, &inner, 0, Suite::Hpke, &[6; 32])
        })
        .unwrap()
    };
    let held = w.p.records.clone();

    // P takes a routed message from a neighbour only.
    let stranger = party(9);
    let message = as_sender(&stranger, |from| {
        route(
            from,
            &w.p1.keys,
            &vids(&[&w.q0, &w.b1]),
            &inner,
            0,
            Suite::Hpke,
            &[6; 32],
        )
    })
    .unwrap();
    refused(
        take(&mut w.p, &message, &stranger, &w.p1),
        "has no relationship to",
    );

    // What P is given: the next hop, the hops after it, and the inner message unread. It is
    // not taken apart: a2 and b2 are in it, and P keeps nothing of them.
    let message = routed(&vids(&[&w.q0, &w.b1]));
    let forward = forwarded(take(&mut w.p, &message, &w.a1, &w.p1));
    assert_eq!(forward.next, w.q0.keys.vid);
    assert_eq!(forward.hops, vids(&[&w.b1]));
    assert_eq!(forward.bytes, inner);
    assert_eq!(w.p.records, held);

    // P sends it on from an identifier that has a relationship with the next hop, to the
    // next hop and no one else.
    let wrong = as_sender(&w.p0, |from| {
        w.p.forward(&forward, from, &w.q1.keys, 0, Suite::Hpke, &[7; 32])
    });
    refused(wrong, "the message goes on to");
    let unrelated = as_sender(&w.p1, |from| {
        w.p.forward(&forward, from, &w.q0.keys, 0, Suite::Hpke, &[7; 32])
    });
    refused(unrelated, "has not invited");
    // A next hop P has no relationship with is an error, as the text has it.
    let message = routed(&vids(&[&stranger, &w.b1]));
    let nowhere = forwarded(take(&mut w.p, &message, &w.a1, &w.p1));
    let lost = as_sender(&w.p0, |from| {
        w.p.forward(&nowhere, from, &stranger.keys, 0, Suite::Hpke, &[7; 32])
    });
    refused(lost, "has not invited");
    assert_eq!(w.p.records, held);

    // The message P makes is from p0 to q0 with one hop fewer, and the same inner message.
    let message = as_sender(&w.p0, |from| {
        w.p.forward(&forward, from, &w.q0.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let parsed = Message::parse(&message).unwrap();
    assert_eq!(
        (parsed.sender(), parsed.receiver()),
        (&w.p0.keys.vid, Some(&w.q0.keys.vid))
    );
    let opened = parsed
        .open(&w.p0.keys, Some(&w.q0.receiver()))
        .unwrap()
        .hop()
        .unwrap();
    assert_eq!((opened.hops, opened.bytes), (vids(&[&w.b1]), inner.clone()));

    // What an intermediary passes on is not looked into, so what is no message goes on too:
    // it is the destination that refuses it.
    let head = head(w.a1.keys.vid.as_str(), w.p1.keys.vid.as_str());
    let field = bytes(w.a1.keys.vid.as_str().as_bytes());
    let hops = group('J', &bytes(w.q0.keys.vid.as_str().as_bytes()));
    let payload = group('Z', &format!("XHOP{field}{hops}4BAA-CAA"));
    let text = signed(
        &format!("{head}{}", hpke(&head, &payload, &w.p1)),
        &w.a1.signer,
    );
    let message = Message::parse_text(&text).unwrap();
    let odd = forwarded(w.p.receive(&message, &w.a1.keys, &w.p1.receiver()));
    let sent = as_sender(&w.p0, |from| {
        w.p.forward(&odd, from, &w.q0.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let nested = arrived(take(&mut w.q, &sent, &w.p0, &w.q0));
    refused(
        nested.message().map(|_| ()),
        "a message starts with the count code -E",
    );

    // An endpoint is given a routed message inside another message, and refuses it: a
    // routed message comes from a neighbour.
    let inside = as_sender(&w.a1, |from| {
        openkeri_tsp::nest(
            from,
            &w.p1.keys,
            &routed(&vids(&[&w.q0, &w.b1])),
            0,
            Suite::Hpke,
            &[8; 32],
        )
    })
    .unwrap();
    let nested = arrived(take(&mut w.p, &inside, &w.a1, &w.p1));
    refused(
        w.p.receive_nested(&nested, &w.a1.keys, Some(&w.p1.receiver())),
        "a routed message comes from a neighbour, and this one came inside another message",
    );
    assert_eq!(w.p.records, held);
}

#[test]
fn the_destination_verifies_the_inner_sender_whoever_its_intermediary_is() {
    let mut w = world();
    w.related();
    let held = w.bob.records.clone();

    // Q itself nests a message it says is from a2. Bob holds it to a2's keys.
    let forged = as_sender(&w.q1, |from| {
        sign(from, Some(&w.b2.keys.vid), b"from a2", 0)
    })
    .unwrap();
    let message = as_sender(&w.q1, |from| {
        openkeri_tsp::nest(from, &w.b1.keys, &forged, 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let nested = arrived(take(&mut w.bob, &message, &w.q1, &w.b1));
    refused(
        w.bob
            .receive_nested(&nested, &w.a2.keys, Some(&w.b2.receiver())),
        "the message is from",
    );
    // And as Q's own it is from a sender b2 has no relationship with.
    refused(
        w.bob
            .receive_nested(&nested, &w.q1.keys, Some(&w.b2.receiver())),
        "has no relationship to",
    );

    // An invite that came over the route is no nested relationship with Q: a2 and b2 have
    // no path through Q's relationship, and a message of theirs is taken from any neighbour.
    assert_eq!(
        w.bob.records.path(&w.b2.keys.vid, &w.a2.keys.vid).unwrap(),
        Some(Path::Routed {
            via: w.b1.keys.vid.clone(),
            hops: vids(&[&w.q1, &w.p0, &w.a1]),
        })
    );
    assert_eq!(w.bob.records, held);

    // Bob is an endpoint: a message with hops left is his to send on or not, and nothing in
    // the table changes by it.
    let inner = as_sender(&w.a2, |from| {
        seal(from, &w.b2.keys, b"x", 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let message = as_sender(&w.q1, |from| {
        route(
            from,
            &w.b1.keys,
            &vids(&[&w.p0]),
            &inner,
            0,
            Suite::Hpke,
            &[6; 32],
        )
    })
    .unwrap();
    assert!(matches!(
        take(&mut w.bob, &message, &w.q1, &w.b1).unwrap(),
        Event::Forward(_)
    ));
    assert_eq!(w.bob.records, held);
}

#[test]
fn a_hop_list_is_held_to_its_layout() {
    let mut w = world();
    let held = w.p.records.clone();
    let head = head(w.a1.keys.vid.as_str(), w.p1.keys.vid.as_str());
    let field = bytes(w.a1.keys.vid.as_str().as_bytes());
    let hop = bytes(w.q0.keys.vid.as_str().as_bytes());
    let inner = "-EAA";
    let seventeen = group('J', &hop.repeat(MAX_HOPS + 1));
    let cases = [
        // No list at all, another group in its place, and a list that counts more than the
        // payload has.
        (
            format!("4BAA{inner}"),
            "the text does not start with a count code",
        ),
        (
            format!("-AAA4BAA{inner}"),
            "the hop list starts with the count code -J",
        ),
        (
            format!("-JAZ{hop}4BAA{inner}"),
            "the hop list ends before what its count code counts",
        ),
        // What the list counts is identifiers and nothing else.
        (
            format!("{}4BAA{inner}", group('J', "4BAA")),
            "the hop list has an empty identifier",
        ),
        (
            format!("{}4BAA{inner}", group('J', "0AAAAAAAAAAAAAAAAAAAAAAA")),
            "",
        ),
        (
            format!("{}4BAA{inner}", group('J', &bytes(b"not an identifier"))),
            "",
        ),
        (
            format!("{seventeen}4BAA{inner}"),
            "the hop list has more than 16 identifiers",
        ),
        // The padding field is there, and a message after it.
        (format!("{}{inner}", group('J', &hop)), ""),
        (
            format!("{}4BAA", group('J', &hop)),
            "has a message inside it, and this one has none",
        ),
    ];
    for (fields, why) in cases {
        let payload = group('Z', &format!("XHOP{field}{fields}"));
        let text = signed(
            &format!("{head}{}", hpke(&head, &payload, &w.p1)),
            &w.a1.signer,
        );
        let message = Message::parse_text(&text).unwrap();
        refused(w.p.receive(&message, &w.a1.keys, &w.p1.receiver()), why);
        let opened = message.open(&w.a1.keys, Some(&w.p1.receiver())).unwrap();
        refused(opened.hop().map(|_| ()), why);
    }
    assert_eq!(w.p.records, held);

    // The longest list is taken.
    let sixteen = group('J', &hop.repeat(MAX_HOPS));
    let payload = group('Z', &format!("XHOP{field}{sixteen}4BAA{inner}"));
    let text = signed(
        &format!("{head}{}", hpke(&head, &payload, &w.p1)),
        &w.a1.signer,
    );
    let message = Message::parse_text(&text).unwrap();
    let forward = forwarded(w.p.receive(&message, &w.a1.keys, &w.p1.receiver()));
    assert_eq!(forward.hops.len(), MAX_HOPS - 1);
}

#[test]
fn a_referral_may_ask_for_its_accept_over_a_reply_path() {
    let (a1, a2, b1) = (party(1), party(2), party(3));
    let (mut alice, mut bob) = (Ends::default(), Ends::default());
    relate(&mut alice, &a1, &mut bob, &b1);
    let back = vids(&[&party(10), &a1]);
    let written = long(&a2).vid;
    let message = as_sender(&a1, |from| {
        as_sender(&a2, |new| {
            let new = openkeri_tsp::Introduction {
                signer: new,
                written: &written,
            };
            alice.refer_routed(
                from,
                &new,
                &b1.keys,
                &back,
                &[5; 16],
                0,
                Suite::Hpke,
                &[5; 32],
            )
        })
    })
    .unwrap();
    let Event::Referred {
        digest,
        new,
        reply_path,
    } = take(&mut bob, &message, &a1, &b1).unwrap()
    else {
        panic!("a referral");
    };
    assert_eq!((new, &reply_path), (a2.keys.vid.clone(), &back));
    // The path waits with the referral, and its signature is over it.
    let Some(openkeri_tsp::Pending::Received {
        reply_path,
        referral,
        ..
    }) = bob.records.referral(&digest).unwrap()
    else {
        panic!("a referral that waits");
    };
    assert_eq!(reply_path, back);
    referral.verify(&a2.keys).unwrap();
}

#[test]
fn an_intermediary_forms_a_relationship_with_a_public_next_hop_and_then_sends_on() {
    // P and Q are not neighbours yet. Alice is P's, and Bob is Q's.
    let (a1, p0, p1) = (party(1), party(10), party(11));
    let (q0, q1, b1) = (party(20), party(21), party(3));
    let (a2, b2) = (party(2), party(4));
    let (mut alice, mut p) = (Ends::default(), Ends::default());
    let (mut q, mut bob) = (Ends::default(), Ends::default());
    relate(&mut alice, &a1, &mut p, &p1);
    relate(&mut q, &q1, &mut bob, &b1);

    let inner = as_sender(&a2, |from| {
        seal(from, &b2.keys, b"end to end", 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let message = as_sender(&a1, |from| {
        route(
            from,
            &p1.keys,
            &vids(&[&q0, &b1]),
            &inner,
            0,
            Suite::Hpke,
            &[6; 32],
        )
    })
    .unwrap();
    let forward = forwarded(take(&mut p, &message, &a1, &p1));
    assert_eq!(forward.next, q0.keys.vid);

    // P has no relationship with the next hop, so nothing goes on yet.
    assert!(!p.sends_to(&p0.keys.vid, &q0.keys.vid).unwrap());
    let early = as_sender(&p0, |from| {
        p.forward(&forward, from, &q0.keys, 0, Suite::Hpke, &[7; 32])
    });
    refused(early, "has not invited");
    // Q takes no routed message from a sender it has no relationship with either.
    let unknown = as_sender(&p0, |from| {
        route(
            from,
            &q0.keys,
            &vids(&[&b1]),
            &inner,
            0,
            Suite::Hpke,
            &[7; 32],
        )
    })
    .unwrap();
    refused(take(&mut q, &unknown, &p0, &q0), "has no relationship to");

    // The next hop is public: P resolves it and invites it, as any relationship is formed.
    // The one direction is enough to send the message on.
    let invite = as_sender(&p0, |from| {
        p.invite(from, &q0.keys, &[8; 16], 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    assert!(matches!(
        take(&mut q, &invite, &p0, &q0).unwrap(),
        Event::Invited { .. }
    ));
    assert!(p.sends_to(&p0.keys.vid, &q0.keys.vid).unwrap());
    // Not the other way: Q has not invited P.
    assert!(!q.sends_to(&q0.keys.vid, &p0.keys.vid).unwrap());
    let on = as_sender(&p0, |from| {
        p.forward(&forward, from, &q0.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();

    // Q sends it on to Bob, who finds Alice's message in it.
    let forward = forwarded(take(&mut q, &on, &p0, &q0));
    assert_eq!((&forward.next, forward.hops.len()), (&b1.keys.vid, 0));
    let last = as_sender(&q1, |from| {
        q.forward(&forward, from, &b1.keys, 0, Suite::Hpke, &[10; 32])
    })
    .unwrap();
    let nested = arrived(take(&mut bob, &last, &q1, &b1));
    assert_eq!(nested.bytes(), &inner[..]);
}
