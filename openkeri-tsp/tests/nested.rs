//! Nested messages and nested relationships: a relationship formed inside another and used
//! only there, nesting inside a nested relationship, a referral inside one, and a refusal
//! for each rule. After each refusal the table is what it was.

mod common;

use common::{bytes, group, head, party, sender, signed, Party};
use openkeri::cesr;
use openkeri::cipher;
use openkeri::digest::digest;
use openkeri_tsp::{
    accept_nested, decline, invite_nested, nest, peer, seal, sign, Event, Introduction, Keys,
    Memory, Message, Nested, Path, Pending, Relationships, Sender, State, Suite, Table, Vid,
    MAX_DEPTH,
};

type Ends = Table<Memory>;

fn refused<T: std::fmt::Debug>(result: openkeri_tsp::Result<T>, why: &str) {
    let error = result.expect_err(why).0;
    assert!(error.contains(why), "refused for: {error}\nexpected: {why}");
}

/// Runs `make` with `party` as the sender, signing with its one key.
fn as_sender<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let signers = [(0, &party.signer)];
    make(&sender(party, &signers))
}

/// As `as_sender`, with the party named by the long form of its `did:peer:4`: how a new
/// identifier is introduced.
fn introduced<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let keys = long(party);
    let signers = [(0, &party.signer)];
    make(&Sender {
        keys: &keys,
        signers: &signers,
    })
}

fn long(party: &Party) -> Keys {
    let encryption = cipher::public_from_signing_key(&party.signer.public_key()).unwrap();
    let long = peer::long_form(&party.signer.public_key(), &encryption, "tsp://").unwrap();
    Keys {
        vid: Vid::new(&long).unwrap(),
        ..party.keys.clone()
    }
}

/// A relationship between `a` in `ours` and `b` in `theirs` that stands in both directions.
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

/// `table` takes `message`, which arrived from `from` for `to`.
fn take(table: &mut Ends, message: &[u8], from: &Party, to: &Party) -> openkeri_tsp::Result<Event> {
    table.receive(&Message::parse(message)?, &from.keys, &to.receiver())
}

/// As `take`, for a message that is a nested one: the inner message and what it came inside.
fn unwrap(table: &mut Ends, message: &[u8], from: &Party, to: &Party) -> Nested {
    match take(table, message, from, to).unwrap() {
        Event::Nested(nested) => nested,
        other => panic!("{other:?}"),
    }
}

/// The nested message `from` makes around `inner` for `to`, with no table asked.
fn nested(inner: &[u8], from: &Party, to: &Party, n: u8) -> Vec<u8> {
    as_sender(from, |outer| {
        nest(outer, &to.keys, inner, 0, Suite::Hpke, &[n; 32])
    })
    .unwrap()
}

fn application(event: openkeri_tsp::Result<Event>) -> Vec<u8> {
    match event.unwrap() {
        Event::Application(bytes) => bytes.to_vec(),
        other => panic!("{other:?}"),
    }
}

/// Alice with `a0` and Bob with `b0` in a relationship, and `a1` and `b1` in one nested
/// inside it. Gives the two tables and the digest of the nested invite.
fn nested_pair(a0: &Party, a1: &Party, b0: &Party, b1: &Party) -> (Ends, Ends, String) {
    let (mut alice, mut bob) = (Ends::default(), Ends::default());
    relate(&mut alice, a0, &mut bob, b0);
    let message = introduced(a1, |new| {
        as_sender(a0, |outer| {
            alice.invite_nested(new, outer, &b0.keys, &[3; 16], 0, Suite::Hpke, &[3; 32])
        })
    })
    .unwrap();
    let inner = unwrap(&mut bob, &message, a0, b0);
    let new = peer::resolve(inner.message().unwrap().sender().as_str()).unwrap();
    let Event::NestedInvited { digest, new } = bob.receive_nested(&inner, &new, None).unwrap()
    else {
        panic!("the invite of a nested relationship");
    };
    let message = introduced(b1, |ours| {
        as_sender(b0, |outer| {
            bob.accept_nested(
                &digest,
                ours,
                &new,
                outer,
                &a0.keys,
                0,
                Suite::Hpke,
                &[4; 32],
            )
        })
    })
    .unwrap();
    let inner = unwrap(&mut alice, &message, b0, a0);
    let event = alice.receive_nested(&inner, &b1.keys, Some(&a1.receiver()));
    assert!(matches!(event.unwrap(), Event::Accepted { .. }));
    (alice, bob, digest)
}

#[test]
fn a_nested_relationship_is_formed_inside_one_that_stands_and_used_only_there() {
    let (a0, a1, b0, b1) = (party(1), party(2), party(3), party(4));
    let (mut alice, mut bob) = (Ends::default(), Ends::default());
    let why = "a nested relationship is formed inside a relationship that stands in both";

    // Not before the outer relationship stands.
    let early = introduced(&a1, |new| {
        as_sender(&a0, |outer| {
            alice.invite_nested(new, outer, &b0.keys, &[3; 16], 0, Suite::Hpke, &[3; 32])
        })
    });
    refused(early, why);
    relate(&mut alice, &a0, &mut bob, &b0);

    // Alice's invite: signed by her new identifier, to no one, inside a message to Bob.
    let message = introduced(&a1, |new| {
        as_sender(&a0, |outer| {
            alice.invite_nested(new, outer, &b0.keys, &[3; 16], 0, Suite::Hpke, &[3; 32])
        })
    })
    .unwrap();
    let outside = Message::parse(&message).unwrap();
    assert_eq!(
        (outside.sender(), outside.receiver()),
        (&a0.keys.vid, Some(&b0.keys.vid))
    );
    let inner = unwrap(&mut bob, &message, &a0, &b0);
    assert_eq!(inner.outer(), (&b0.keys.vid, &a0.keys.vid));
    let read = inner.message().unwrap();
    assert_eq!((read.sender(), read.receiver()), (&long(&a1).vid, None));
    assert_eq!(read.suite(), None);

    // Bob verifies the new identifier from the invite itself, and from nothing else.
    refused(
        bob.receive_nested(&inner, &a0.keys, None),
        "the message is from",
    );
    let new = peer::resolve(read.sender().as_str()).unwrap();
    let Event::NestedInvited { digest, new } = bob.receive_nested(&inner, &new, None).unwrap()
    else {
        panic!("the invite of a nested relationship");
    };
    assert_eq!(new, a1.keys.vid);
    let waits = Pending::NestedReceived {
        local: b0.keys.vid.clone(),
        remote: a0.keys.vid.clone(),
        new: new.clone(),
    };
    assert_eq!(bob.records.referral(&digest).unwrap(), Some(waits));
    assert_eq!(bob.records.state(&b1.keys.vid, &new).unwrap(), None);

    // His accept answers that invite, for that identifier, inside that relationship.
    let held = bob.records.clone();
    let none = "no invite of a nested relationship waits under that digest";
    let accept = |bob: &mut Ends, digest: &str, their_new: &Vid, outer: &Party, to: &Party| {
        introduced(&b1, |ours| {
            as_sender(outer, |outer| {
                bob.accept_nested(
                    digest,
                    ours,
                    their_new,
                    outer,
                    &to.keys,
                    0,
                    Suite::Hpke,
                    &[4; 32],
                )
            })
        })
    };
    let other = digest.replace(&digest[1..3], "AA");
    refused(accept(&mut bob, &other, &new, &b0, &a0), none);
    refused(accept(&mut bob, &digest, &a0.keys.vid, &b0, &a0), none);
    refused(accept(&mut bob, &digest, &new, &b1, &a0), none);
    assert_eq!(bob.records, held);
    let message = accept(&mut bob, &digest, &new, &b0, &a0).unwrap();
    let inside = Path::Nested {
        local: b0.keys.vid.clone(),
        remote: a0.keys.vid.clone(),
    };
    assert!(matches!(
        bob.records.state(&b1.keys.vid, &new).unwrap(),
        Some(State::Both { .. })
    ));
    assert_eq!(bob.records.path(&b1.keys.vid, &new).unwrap(), Some(inside));
    assert_eq!(bob.records.referral(&digest).unwrap(), None);
    refused(accept(&mut bob, &digest, &new, &b0, &a0), none);

    // Alice takes it: signed by his new identifier, to hers.
    let inner = unwrap(&mut alice, &message, &b0, &a0);
    let read = inner.message().unwrap();
    assert_eq!(
        (read.sender(), read.receiver()),
        (&long(&b1).vid, Some(&a1.keys.vid))
    );
    assert_eq!(read.suite(), None);
    let theirs = peer::resolve(read.sender().as_str()).unwrap();
    let event = alice
        .receive_nested(&inner, &theirs, Some(&a1.receiver()))
        .unwrap();
    let Event::Accepted {
        digest: answered, ..
    } = event
    else {
        panic!("an accept");
    };
    assert_eq!(answered, digest);
    let inside = Path::Nested {
        local: a0.keys.vid.clone(),
        remote: b0.keys.vid.clone(),
    };
    assert_eq!(
        alice.records.path(&a1.keys.vid, &b1.keys.vid).unwrap(),
        Some(inside)
    );
    assert_eq!(alice.records.referral(&digest).unwrap(), None);
    // The same accept again answers nothing.
    refused(
        alice.receive_nested(&inner, &theirs, Some(&a1.receiver())),
        "the accept answers no invite of ours that waits",
    );

    // A message of the new relationship, sealed and then signed only, inside the outer one.
    let sealed = as_sender(&a1, |from| {
        alice.seal(from, &b1.keys, b"inside", 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let clear = as_sender(&a1, |from| {
        sign(from, Some(&b1.keys.vid), b"in the clear", 0)
    })
    .unwrap();
    for (inner, body) in [(&sealed, &b"inside"[..]), (&clear, b"in the clear")] {
        let message = as_sender(&a0, |outer| {
            alice.nest(inner, outer, &b0.keys, 0, Suite::Hpke, &[6; 32])
        })
        .unwrap();
        let arrived = unwrap(&mut bob, &message, &a0, &b0);
        assert_eq!(arrived.bytes(), &inner[..]);
        let event = bob.receive_nested(&arrived, &a1.keys, Some(&b1.receiver()));
        assert_eq!(application(event), body);
    }

    // Nowhere else. Not on its own:
    let alone = "is nested: its messages come inside those of";
    refused(take(&mut bob, &sealed, &a1, &b1), alone);
    // and not inside another relationship of the same two, by the table or without it.
    let (a2, b2) = (party(5), party(6));
    relate(&mut alice, &a2, &mut bob, &b2);
    let elsewhere = as_sender(&a2, |outer| {
        alice.nest(&sealed, outer, &b2.keys, 0, Suite::Hpke, &[6; 32])
    });
    refused(elsewhere, "have no relationship nested inside that of");
    let arrived = unwrap(&mut bob, &nested(&sealed, &a2, &b2, 6), &a2, &b2);
    refused(
        bob.receive_nested(&arrived, &a1.keys, Some(&b1.receiver())),
        alone,
    );

    // A decline ends it, inside the outer one, and the answer goes back the same way.
    let held = bob.records.clone();
    let inner = as_sender(&a1, |from| {
        alice.decline(from, &b1.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    refused(take(&mut bob, &inner, &a1, &b1), alone);
    assert_eq!(bob.records, held);
    let message = as_sender(&a0, |outer| {
        alice.nest(&inner, outer, &b0.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let arrived = unwrap(&mut bob, &message, &a0, &b0);
    let event = bob
        .receive_nested(&arrived, &a1.keys, Some(&b1.receiver()))
        .unwrap();
    assert_eq!(
        event,
        Event::Ended {
            answer: Some(digest.clone())
        }
    );
    assert_eq!(bob.records.state(&b1.keys.vid, &a1.keys.vid).unwrap(), None);
    let answer = as_sender(&b1, |from| {
        decline(from, &a1.keys, &digest, 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    let message = as_sender(&b0, |outer| {
        bob.nest(&answer, outer, &a0.keys, 0, Suite::Hpke, &[8; 32])
    });
    assert!(message.is_ok());
    // The outer relationship stands as it did.
    assert!(matches!(
        bob.records.state(&b0.keys.vid, &a0.keys.vid).unwrap(),
        Some(State::Both { .. })
    ));
}

fn digest_by_hand(before: &str, after: &str) -> String {
    let mut input = cesr::to_binary(before).unwrap();
    input.extend([0x23; 33]);
    input.extend(cesr::to_binary(after).unwrap());
    digest("I", &input).unwrap()
}

/// A signed-only invite from `from` built by hand: `to` is its receiver or empty, and
/// `path` its reply path.
fn clear_invite(from: &Party, to: &str, path: &str) -> Vec<u8> {
    let head = head(from.keys.vid.as_str(), to);
    let start = format!("XRFI{}", bytes(from.keys.vid.as_str().as_bytes()));
    let nonce = cesr::encode("0A", &[3; 16]).unwrap();
    let digest = digest_by_hand(&format!("{head}{start}"), &format!("{nonce}{path}-JAA"));
    let payload = group('Z', &format!("{start}{digest}{nonce}{path}-JAA4BAA"));
    cesr::to_binary(&signed(&format!("{head}{payload}"), &from.signer)).unwrap()
}

#[test]
fn the_invite_and_the_accept_of_a_nested_relationship_are_held_to_their_form() {
    let (a0, a1, b0, b1) = (party(1), party(2), party(3), party(4));
    let (mut alice, mut bob) = (Ends::default(), Ends::default());
    relate(&mut alice, &a0, &mut bob, &b0);
    let held = bob.records.clone();

    // The invite is hidden by the message around it. Alone it is refused: with the long
    // form, which nothing hid, and with the short form, in the clear.
    let (inner, _) = introduced(&a1, |new| invite_nested(new, &[3; 16], 0, Suite::Hpke)).unwrap();
    let alone = Message::parse(&inner).unwrap().open(&long_keys(&a1), None);
    refused(
        alone.map(|_| ()),
        "the long form of a did:peer:4 names the sender only in the invite or the accept",
    );
    let (short, _) = as_sender(&a1, |new| invite_nested(new, &[3; 16], 0, Suite::Hpke)).unwrap();
    refused(
        take(&mut bob, &short, &a1, &b0),
        "a message of type XRFI comes sealed, and this one is in the clear",
    );

    // Inside the nested message, the short form is taken as well as the long.
    let arrived = unwrap(&mut bob, &nested(&short, &a0, &b0, 1), &a0, &b0);
    assert!(matches!(
        bob.receive_nested(&arrived, &a1.keys, None).unwrap(),
        Event::NestedInvited { .. }
    ));
    bob.records = held.clone();

    // It names no receiver, has no reply path, and is taken with no identifier of ours.
    let named = clear_invite(&a1, b1.keys.vid.as_str(), "-JAA");
    let arrived = unwrap(&mut bob, &nested(&named, &a0, &b0, 1), &a0, &b0);
    refused(
        bob.receive_nested(&arrived, &a1.keys, Some(&b1.receiver())),
        "an invite in the clear is that of a nested relationship, which names no receiver",
    );
    refused(
        bob.receive_nested(&arrived, &a1.keys, None),
        "only the invite of a nested relationship names none",
    );
    let path = group('J', &bytes(b"did:example:hop"));
    let arrived = unwrap(
        &mut bob,
        &nested(&clear_invite(&a1, "", &path), &a0, &b0, 1),
        &a0,
        &b0,
    );
    refused(
        bob.receive_nested(&arrived, &a1.keys, None),
        "the invite of a nested relationship has no referral and no reply path",
    );
    assert_eq!(bob.records, held);

    // The relationship it came inside stands in both directions.
    let (a2, b2) = (party(5), party(6));
    let message = as_sender(&a2, |from| {
        alice.invite(from, &b2.keys, &[1; 16], 0, Suite::Hpke, &[1; 32])
    })
    .unwrap();
    let Event::Invited {
        digest: one_way, ..
    } = take(&mut bob, &message, &a2, &b2).unwrap()
    else {
        panic!("an invite");
    };
    let held = bob.records.clone();
    let arrived = unwrap(&mut bob, &nested(&short, &a2, &b2, 1), &a2, &b2);
    refused(
        bob.receive_nested(&arrived, &a1.keys, None),
        "a nested relationship is formed inside a relationship that stands in both directions",
    );
    assert_eq!(bob.records, held);

    // An accept in the clear answers a nested invite and no other: not Alice's invite to b2.
    let held = alice.records.clone();
    let (answer, _) = as_sender(&b2, |from| {
        accept_nested(from, &a2.keys.vid, &one_way, 0, Suite::Hpke)
    })
    .unwrap();
    let arrived = unwrap(&mut alice, &nested(&answer, &b0, &a0, 2), &b0, &a0);
    refused(
        alice.receive_nested(&arrived, &b2.keys, Some(&a2.receiver())),
        "an accept in the clear answers the invite of a nested relationship, and this one answers another",
    );
    // Nor alone, where nothing hid it.
    refused(
        take(&mut alice, &answer, &b2, &a2),
        "a message of type XRFA comes sealed, and this one is in the clear",
    );
    assert_eq!(alice.records, held);

    // The accept of a nested invite comes inside the relationship the invite went inside,
    // and names its receiver.
    let message = introduced(&a1, |new| {
        as_sender(&a0, |outer| {
            alice.invite_nested(new, outer, &b0.keys, &[3; 16], 0, Suite::Hpke, &[3; 32])
        })
    })
    .unwrap();
    let arrived = unwrap(&mut bob, &message, &a0, &b0);
    let Event::NestedInvited { digest, .. } =
        bob.receive_nested(&arrived, &long_keys(&a1), None).unwrap()
    else {
        panic!("the invite of a nested relationship");
    };
    let held = alice.records.clone();
    let (answer, _) = as_sender(&b1, |from| {
        accept_nested(from, &a1.keys.vid, &digest, 0, Suite::Hpke)
    })
    .unwrap();
    // Alice and Bob have a second relationship, which the accept does not come inside.
    let (a3, b3) = (party(9), party(10));
    relate(&mut alice, &a3, &mut bob, &b3);
    let related = alice.records.clone();
    let arrived = unwrap(&mut alice, &nested(&answer, &b3, &a3, 2), &b3, &a3);
    refused(
        alice.receive_nested(&arrived, &b1.keys, Some(&a1.receiver())),
        "the accept of a nested relationship comes inside the relationship of",
    );
    assert_eq!(alice.records, related);
    // An accept to no one, built by hand.
    let head = head(b1.keys.vid.as_str(), "");
    let start = format!("XRFA{}", bytes(b1.keys.vid.as_str().as_bytes()));
    let reply = digest_by_hand(&format!("{head}{start}{digest}"), "");
    let payload = group('Z', &format!("{start}{digest}{reply}4BAA"));
    let to_no_one = cesr::to_binary(&signed(&format!("{head}{payload}"), &b1.signer)).unwrap();
    let arrived = unwrap(&mut alice, &nested(&to_no_one, &b0, &a0, 2), &b0, &a0);
    refused(
        alice.receive_nested(&arrived, &b1.keys, Some(&a1.receiver())),
        "an accept names its receiver",
    );
    assert_eq!(alice.records, related);
    let _ = held;

    // Bob declines instead: over the outer relationship, by the digest of the invite.
    let message = as_sender(&b0, |from| {
        bob.decline_referral(&digest, from, &a0.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    assert_eq!(bob.records.referral(&digest).unwrap(), None);
    assert_eq!(
        take(&mut alice, &message, &b0, &a0).unwrap(),
        Event::Ended { answer: None }
    );
    assert_eq!(alice.records.referral(&digest).unwrap(), None);
    // What he declined he no longer accepts, and her side takes no accept of it.
    let late = introduced(&b1, |ours| {
        as_sender(&b0, |outer| {
            bob.accept_nested(
                &digest,
                ours,
                &a1.keys.vid,
                outer,
                &a0.keys,
                0,
                Suite::Hpke,
                &[4; 32],
            )
        })
    });
    refused(
        late,
        "no invite of a nested relationship waits under that digest",
    );
    let arrived = unwrap(&mut alice, &nested(&answer, &b0, &a0, 2), &b0, &a0);
    refused(
        alice.receive_nested(&arrived, &b1.keys, Some(&a1.receiver())),
        "the accept answers no invite of ours that waits",
    );
}

fn long_keys(party: &Party) -> Keys {
    peer::resolve(long(party).vid.as_str()).unwrap()
}

#[test]
fn nesting_goes_on_inside_a_nested_relationship_and_stops_at_the_limit() {
    let (a0, a1, b0, b1) = (party(1), party(2), party(3), party(4));
    let (mut alice, mut bob, _) = nested_pair(&a0, &a1, &b0, &b1);
    let (a2, b2) = (party(5), party(6));

    // A third relationship, inside the nested one: its invite is nested twice.
    let message = introduced(&a2, |new| {
        as_sender(&a1, |outer| {
            alice.invite_nested(new, outer, &b1.keys, &[5; 16], 0, Suite::Hpke, &[5; 32])
        })
    })
    .unwrap();
    let message = as_sender(&a0, |outer| {
        alice.nest(&message, outer, &b0.keys, 0, Suite::Hpke, &[6; 32])
    })
    .unwrap();
    let first = unwrap(&mut bob, &message, &a0, &b0);
    let Event::Nested(second) = bob
        .receive_nested(&first, &a1.keys, Some(&b1.receiver()))
        .unwrap()
    else {
        panic!("a nested message");
    };
    assert_eq!(second.outer(), (&b1.keys.vid, &a1.keys.vid));
    let Event::NestedInvited { digest, new } =
        bob.receive_nested(&second, &long_keys(&a2), None).unwrap()
    else {
        panic!("the invite of a nested relationship");
    };
    let message = introduced(&b2, |ours| {
        as_sender(&b1, |outer| {
            bob.accept_nested(
                &digest,
                ours,
                &new,
                outer,
                &a1.keys,
                0,
                Suite::Hpke,
                &[7; 32],
            )
        })
    })
    .unwrap();
    let message = as_sender(&b0, |outer| {
        bob.nest(&message, outer, &a0.keys, 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    let first = unwrap(&mut alice, &message, &b0, &a0);
    let Event::Nested(second) = alice
        .receive_nested(&first, &b1.keys, Some(&a1.receiver()))
        .unwrap()
    else {
        panic!("a nested message");
    };
    let event = alice.receive_nested(&second, &b2.keys, Some(&a2.receiver()));
    assert!(matches!(event.unwrap(), Event::Accepted { .. }));
    let inside = Path::Nested {
        local: a1.keys.vid.clone(),
        remote: b1.keys.vid.clone(),
    };
    assert_eq!(
        alice.records.path(&a2.keys.vid, &b2.keys.vid).unwrap(),
        Some(inside)
    );

    // A message of the innermost relationship goes inside the middle one, inside the outer.
    let inner = as_sender(&a2, |from| {
        alice.seal(from, &b2.keys, b"three deep", 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let skipped = as_sender(&a0, |outer| {
        alice.nest(&inner, outer, &b0.keys, 0, Suite::Hpke, &[9; 32])
    });
    refused(skipped, "have no relationship nested inside that of");
    let middle = as_sender(&a1, |outer| {
        alice.nest(&inner, outer, &b1.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let message = as_sender(&a0, |outer| {
        alice.nest(&middle, outer, &b0.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let first = unwrap(&mut bob, &message, &a0, &b0);
    let Event::Nested(second) = bob
        .receive_nested(&first, &a1.keys, Some(&b1.receiver()))
        .unwrap()
    else {
        panic!("a nested message");
    };
    let event = bob.receive_nested(&second, &a2.keys, Some(&b2.receiver()));
    assert_eq!(application(event), b"three deep");

    // The limit: a message is taken MAX_DEPTH deep and no deeper. Here the same relationship
    // is the outer one at each level, which the text does not forbid.
    let body = as_sender(&a0, |from| {
        alice.seal(from, &b0.keys, b"at the bottom", 0, Suite::Hpke, &[1; 32])
    })
    .unwrap();
    let wrapped = |times: usize| {
        (0..times).fold(body.clone(), |inner, n| {
            nested(&inner, &a0, &b0, n as u8 + 1)
        })
    };
    let held = bob.records.clone();
    let mut arrived = unwrap(&mut bob, &wrapped(MAX_DEPTH), &a0, &b0);
    for _ in 1..MAX_DEPTH {
        let event = bob.receive_nested(&arrived, &a0.keys, Some(&b0.receiver()));
        let Event::Nested(next) = event.unwrap() else {
            panic!("a nested message");
        };
        arrived = next;
    }
    let event = bob.receive_nested(&arrived, &a0.keys, Some(&b0.receiver()));
    assert_eq!(application(event), b"at the bottom");
    let mut arrived = unwrap(&mut bob, &wrapped(MAX_DEPTH + 1), &a0, &b0);
    for _ in 1..MAX_DEPTH {
        let event = bob.receive_nested(&arrived, &a0.keys, Some(&b0.receiver()));
        let Event::Nested(next) = event.unwrap() else {
            panic!("a nested message");
        };
        arrived = next;
    }
    refused(
        bob.receive_nested(&arrived, &a0.keys, Some(&b0.receiver())),
        "messages are taken at most 4 deep, one inside another",
    );
    assert_eq!(bob.records, held);
}

#[test]
fn a_referral_inside_a_nested_relationship_forms_one_beside_it_inside_the_same_outer_one() {
    let (a0, a1, b0, b1) = (party(1), party(2), party(3), party(4));
    let (mut alice, mut bob, _) = nested_pair(&a0, &a1, &b0, &b1);
    let (a2, b2) = (party(5), party(6));

    // Alice introduces a2 over the nested relationship.
    let written = long(&a2).vid;
    let inner = as_sender(&a1, |from| {
        as_sender(&a2, |new| {
            let new = Introduction {
                signer: new,
                written: &written,
            };
            alice.refer(from, &new, &b1.keys, &[5; 16], 0, Suite::Hpke, &[5; 32])
        })
    })
    .unwrap();
    let message = as_sender(&a0, |outer| {
        alice.nest(&inner, outer, &b0.keys, 0, Suite::Hpke, &[6; 32])
    })
    .unwrap();
    let arrived = unwrap(&mut bob, &message, &a0, &b0);
    let Event::Referred { digest, new, .. } = bob
        .receive_nested(&arrived, &a1.keys, Some(&b1.receiver()))
        .unwrap()
    else {
        panic!("a referral");
    };
    assert_eq!(new, a2.keys.vid);

    // Bob accepts from b2. The new relationship is nested inside the same outer one.
    let inner = introduced(&b2, |from| {
        bob.accept_referral(&digest, from, &a2.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let inside = Path::Nested {
        local: b0.keys.vid.clone(),
        remote: a0.keys.vid.clone(),
    };
    assert_eq!(
        bob.records.path(&b2.keys.vid, &a2.keys.vid).unwrap(),
        Some(inside)
    );

    // His accept comes inside that outer relationship: not alone, and not inside the nested
    // one the referral went over.
    let held = alice.records.clone();
    let why = "the referral went over a nested relationship: its accept comes inside";
    refused(
        alice.receive(
            &Message::parse(&inner).unwrap(),
            &long_keys(&b2),
            &a2.receiver(),
        ),
        why,
    );
    let wrong = nested(&nested(&inner, &b1, &a1, 1), &b0, &a0, 2);
    let first = unwrap(&mut alice, &wrong, &b0, &a0);
    let Event::Nested(second) = alice
        .receive_nested(&first, &b1.keys, Some(&a1.receiver()))
        .unwrap()
    else {
        panic!("a nested message");
    };
    refused(
        alice.receive_nested(&second, &long_keys(&b2), Some(&a2.receiver())),
        why,
    );
    assert_eq!(alice.records, held);

    let message = as_sender(&b0, |outer| {
        bob.nest(&inner, outer, &a0.keys, 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    let arrived = unwrap(&mut alice, &message, &b0, &a0);
    let event = alice.receive_nested(&arrived, &long_keys(&b2), Some(&a2.receiver()));
    assert!(matches!(event.unwrap(), Event::Accepted { .. }));
    let inside = Path::Nested {
        local: a0.keys.vid.clone(),
        remote: b0.keys.vid.clone(),
    };
    assert_eq!(
        alice.records.path(&a2.keys.vid, &b2.keys.vid).unwrap(),
        Some(inside)
    );

    // And it is used there.
    let inner = as_sender(&a2, |from| {
        alice.seal(from, &b2.keys, b"beside", 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let message = as_sender(&a0, |outer| {
        alice.nest(&inner, outer, &b0.keys, 0, Suite::Hpke, &[9; 32])
    })
    .unwrap();
    let arrived = unwrap(&mut bob, &message, &a0, &b0);
    let event = bob.receive_nested(&arrived, &a2.keys, Some(&b2.receiver()));
    assert_eq!(application(event), b"beside");
}

#[test]
fn a_nested_message_is_taken_only_from_a_sender_whose_invite_was_taken() {
    let (a0, b0, c0) = (party(1), party(3), party(7));
    let (mut alice, mut bob) = (Ends::default(), Ends::default());
    relate(&mut alice, &a0, &mut bob, &b0);
    let held = bob.records.clone();

    // Carol has no relationship with Bob: what she nests is not looked into.
    let inner = as_sender(&c0, |from| sign(from, Some(&b0.keys.vid), b"x", 0)).unwrap();
    refused(
        take(&mut bob, &nested(&inner, &c0, &b0, 1), &c0, &b0),
        "has no relationship to",
    );

    // A message inside a nested one is held to the table like any other: Carol's, passed
    // on by Alice, is from a sender Bob has no relationship with.
    let arrived = unwrap(&mut bob, &nested(&inner, &a0, &b0, 1), &a0, &b0);
    refused(
        bob.receive_nested(&arrived, &c0.keys, Some(&b0.receiver())),
        "has no relationship to",
    );
    // The keys are the inner sender's, and the receiver the one it names.
    refused(
        bob.receive_nested(&arrived, &a0.keys, Some(&b0.receiver())),
        "the message is from",
    );
    let other = party(8);
    refused(
        bob.receive_nested(&arrived, &c0.keys, Some(&other.receiver())),
        "the message is to",
    );
    assert_eq!(bob.records, held);

    // The nested payload itself: nothing inside, and something that is no message.
    let head = head(a0.keys.vid.as_str(), b0.keys.vid.as_str());
    let field = bytes(a0.keys.vid.as_str().as_bytes());
    for (rest, why) in [
        ("", "has a message inside it, and this one has none"),
        ("4BAA", "the text does not start with a count code"),
        ("-CAA", "a message starts with the count code -E"),
        ("-EAB", "the message ends before what its frame counts"),
    ] {
        let payload = group('Z', &format!("XHOP{field}-JAA4BAA{rest}"));
        let text = signed(
            &format!("{head}{}", common::hpke(&head, &payload, &b0)),
            &a0.signer,
        );
        let message = Message::parse_text(&text).unwrap();
        let event = bob.receive(&message, &a0.keys, &b0.receiver());
        match event {
            Ok(Event::Nested(arrived)) => refused(
                bob.receive_nested(&arrived, &a0.keys, Some(&b0.receiver())),
                why,
            ),
            other => refused(other, why),
        }
    }
    // In the clear it is no nested message: the outer cipher is what hides the inner one.
    let payload = group('Z', &format!("XHOP{field}-JAA4BAA"));
    let text = signed(&format!("{head}{payload}"), &a0.signer);
    let message = Message::parse_text(&text).unwrap();
    refused(
        bob.receive(&message, &a0.keys, &b0.receiver()),
        "a message of type XHOP comes sealed, and this one is in the clear",
    );
    let opened = message.open(&a0.keys, Some(&b0.receiver())).unwrap();
    refused(
        opened.hop(),
        "a nested or routed message is sealed, and this one is in the clear",
    );
    assert_eq!(bob.records, held);
    let _ = seal;
}

#[test]
fn what_is_nested_names_a_relationship_and_a_new_one_replaces_what_an_ended_one_left() {
    let (a0, a1, b0, b1) = (party(1), party(2), party(3), party(4));
    let (mut alice, mut bob, digest) = nested_pair(&a0, &a1, &b0, &b1);

    // The table nests a message of a relationship: one that names its receiver.
    let to_no_one = as_sender(&a1, |from| sign(from, None, b"x", 0)).unwrap();
    let unnamed = as_sender(&a0, |outer| {
        alice.nest(&to_no_one, outer, &b0.keys, 0, Suite::Hpke, &[5; 32])
    });
    refused(
        unnamed,
        "names no receiver, so no relationship it could be of",
    );
    let nothing = as_sender(&a0, |outer| {
        alice.nest(b"\xf8\x40\x00", outer, &b0.keys, 0, Suite::Hpke, &[5; 32])
    });
    assert!(nothing.is_err());
    // Without a table, what is nested is a whole message all the same.
    let nothing = as_sender(&a0, |outer| {
        nest(outer, &b0.keys, b"\xf8\x40\x00", 0, Suite::Hpke, &[5; 32])
    });
    assert!(nothing.is_err());

    // A second nested invite between identifiers that already have a relationship is not
    // accepted.
    let message = introduced(&a1, |new| {
        as_sender(&a0, |outer| {
            alice.invite_nested(new, outer, &b0.keys, &[9; 16], 0, Suite::Hpke, &[9; 32])
        })
    })
    .unwrap();
    let arrived = unwrap(&mut bob, &message, &a0, &b0);
    let Event::NestedInvited {
        digest: second,
        new,
    } = bob.receive_nested(&arrived, &long_keys(&a1), None).unwrap()
    else {
        panic!("the invite of a nested relationship");
    };
    let again = introduced(&b1, |ours| {
        as_sender(&b0, |outer| {
            bob.accept_nested(
                &second,
                ours,
                &new,
                outer,
                &a0.keys,
                0,
                Suite::Hpke,
                &[4; 32],
            )
        })
    });
    refused(again, "already have a relationship");

    // Alice ends the nested relationship. The path is left, so that Bob's answer still goes
    // inside the outer one.
    let inner = as_sender(&a1, |from| {
        alice.decline(from, &b1.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let message = as_sender(&a0, |outer| {
        alice.nest(&inner, outer, &b0.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let arrived = unwrap(&mut bob, &message, &a0, &b0);
    let ended = bob
        .receive_nested(&arrived, &a1.keys, Some(&b1.receiver()))
        .unwrap();
    assert_eq!(
        ended,
        Event::Ended {
            answer: Some(digest)
        }
    );
    assert!(matches!(
        bob.records.path(&b1.keys.vid, &a1.keys.vid).unwrap(),
        Some(Path::Nested { .. })
    ));

    // The same two identifiers then form a relationship of their own, with no outer one:
    // the path the ended one left goes, on both sides, and messages come alone.
    let message = as_sender(&a1, |from| {
        alice.invite(from, &b1.keys, &[8; 16], 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    assert_eq!(
        alice.records.path(&a1.keys.vid, &b1.keys.vid).unwrap(),
        None
    );
    assert!(matches!(
        take(&mut bob, &message, &a1, &b1).unwrap(),
        Event::Invited { .. }
    ));
    assert_eq!(bob.records.path(&b1.keys.vid, &a1.keys.vid).unwrap(), None);
    let message = as_sender(&a1, |from| {
        alice.seal(from, &b1.keys, b"alone", 0, Suite::Hpke, &[8; 32])
    })
    .unwrap();
    assert_eq!(application(take(&mut bob, &message, &a1, &b1)), b"alone");
}
