//! Relationships: forming, the race of two invites, ending, and a referral, with a refusal
//! for each rule the table and the relationship messages are held to. After each refusal the
//! table is what it was.

mod common;

use common::{bytes, group, head, hpke, party, sender, signed, Party};
use openkeri::cesr;
use openkeri::digest::digest;
use openkeri::threshold::Threshold;
use openkeri_tsp::{
    accept, decline, invite, padding, peer, seal, sign, Event, Introduction, Keys, Memory, Message,
    Path, Pending, Relationships, State, Suite, Table, Vid,
};

fn refused<T: std::fmt::Debug>(result: openkeri_tsp::Result<T>, why: &str) {
    let error = result.expect_err(why).0;
    assert!(error.contains(why), "refused for: {error}\nexpected: {why}");
}

/// One endpoint: a party and its table.
struct End {
    party: Party,
    table: Table<Memory>,
}

fn end(n: u8) -> End {
    End {
        party: party(n),
        table: Table::default(),
    }
}

impl End {
    fn vid(&self) -> &Vid {
        &self.party.keys.vid
    }

    fn state(&self, other: &End) -> Option<State> {
        self.table.records.state(self.vid(), other.vid()).unwrap()
    }

    fn invite(&mut self, to: &End, n: u8) -> Vec<u8> {
        let signers = [(0, &self.party.signer)];
        let from = sender(&self.party, &signers);
        self.table
            .invite(&from, &to.party.keys, &[n; 16], 0, Suite::Hpke, &[n; 32])
            .unwrap()
    }

    fn accept(&mut self, to: &End) -> Vec<u8> {
        let signers = [(0, &self.party.signer)];
        let from = sender(&self.party, &signers);
        self.table
            .accept(&from, &to.party.keys, 0, Suite::Hpke, &[21; 32])
            .unwrap()
    }

    fn decline(&mut self, to: &End) -> openkeri_tsp::Result<Vec<u8>> {
        let signers = [(0, &self.party.signer)];
        let from = sender(&self.party, &signers);
        self.table
            .decline(&from, &to.party.keys, 0, Suite::Hpke, &[22; 32])
    }

    fn say(&self, to: &End, body: &[u8]) -> openkeri_tsp::Result<Vec<u8>> {
        let signers = [(0, &self.party.signer)];
        let from = sender(&self.party, &signers);
        self.table
            .seal(&from, &to.party.keys, body, 0, Suite::Hpke, &[23; 32])
    }

    /// Takes a message in bytes from `from`.
    fn take(&mut self, from: &End, message: &[u8]) -> openkeri_tsp::Result<Event> {
        self.take_text(from, &cesr::to_text(message).unwrap())
    }

    fn take_text(&mut self, from: &End, text: &str) -> openkeri_tsp::Result<Event> {
        let message = Message::parse_text(text)?;
        self.table
            .receive(&message, &from.party.keys, &self.party.receiver())
    }
}

/// Alice and Bob with a relationship that stands in both directions, and its two digests.
fn related() -> (End, End, String, String) {
    let (mut alice, mut bob) = (end(1), end(2));
    let message = alice.invite(&bob, 1);
    bob.take(&alice, &message).unwrap();
    let message = bob.accept(&alice);
    let Event::Accepted {
        digest,
        reply_digest,
    } = alice.take(&bob, &message).unwrap()
    else {
        panic!("an accept");
    };
    (alice, bob, digest, reply_digest)
}

fn application(event: openkeri_tsp::Result<Event>) -> Vec<u8> {
    match event.unwrap() {
        Event::Application(bytes) => bytes.to_vec(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_invite_and_its_accept_form_a_relationship_one_direction_at_a_time() {
    let (mut alice, mut bob) = (end(1), end(2));

    // Before any invite neither makes an application message, and neither takes one.
    refused(alice.say(&bob, b"too early"), "has not invited");
    let signers = [(0, &alice.party.signer)];
    let early = seal(
        &sender(&alice.party, &signers),
        &bob.party.keys,
        b"too early",
        0,
        Suite::Hpke,
        &[9; 32],
    )
    .unwrap();
    refused(bob.take(&alice, &early), "has no relationship to");
    assert_eq!(bob.state(&alice), None);

    // Alice invites. Her side waits; Bob's holds her invite under the same digest.
    let message = alice.invite(&bob, 1);
    let Some(State::Invited { digest }) = alice.state(&bob) else {
        panic!("an invite that waits");
    };
    assert!(digest.starts_with('I') && digest.len() == 44, "{digest}");
    let event = bob.take(&alice, &message).unwrap();
    assert_eq!(
        event,
        Event::Invited {
            digest: digest.clone(),
            reply_path: vec![],
        }
    );
    assert_eq!(
        bob.state(&alice),
        Some(State::Received {
            digest: digest.clone()
        })
    );

    // One direction stands: from Alice to Bob, and not yet back.
    let message = alice.say(&bob, b"from alice").unwrap();
    assert_eq!(application(bob.take(&alice, &message)), b"from alice");
    refused(bob.say(&alice, b"from bob"), "has not invited");
    // The message that was too early is taken now: the relationship is of the identifiers.
    assert_eq!(application(bob.take(&alice, &early)), b"too early");

    // Bob accepts. Both sides hold the same two digests.
    let message = bob.accept(&alice);
    let event = alice.take(&bob, &message).unwrap();
    let Event::Accepted {
        digest: named,
        reply_digest,
    } = event
    else {
        panic!("an accept");
    };
    assert_eq!(named, digest);
    assert_ne!(reply_digest, digest);
    let both = Some(State::Both {
        digest,
        reply_digest,
    });
    assert_eq!(alice.state(&bob), both);
    assert_eq!(bob.state(&alice), both);

    let message = bob.say(&alice, b"from bob").unwrap();
    assert_eq!(application(alice.take(&bob, &message)), b"from bob");
    let message = alice.say(&bob, b"and back").unwrap();
    assert_eq!(application(bob.take(&alice, &message)), b"and back");

    // A relationship is a pair: Bob's with Alice is none with Carol.
    let carol = end(3);
    refused(bob.say(&carol, b"to carol"), "has not invited");
}

#[test]
fn a_signed_only_application_message_needs_the_relationship_too() {
    let (mut alice, mut bob) = (end(1), end(2));
    let signers = [(0, &alice.party.signer)];
    let from = sender(&alice.party, &signers);
    let named = sign(&from, Some(bob.vid()), b"to bob", 0).unwrap();
    let open = sign(&from, None, b"to anyone", 0).unwrap();
    refused(bob.take(&alice, &named), "has no relationship to");
    refused(bob.take(&alice, &open), "has no relationship to");

    let message = alice.invite(&bob, 1);
    bob.take(&alice, &message).unwrap();
    assert_eq!(application(bob.take(&alice, &named)), b"to bob");
    assert_eq!(application(bob.take(&alice, &open)), b"to anyone");
}

#[test]
fn of_two_invites_sent_at_once_the_one_with_the_lower_digest_is_kept() {
    // Whichever way the digests fall, both sides keep the same invite.
    for n in 1..=6u8 {
        let (mut alice, mut bob) = (end(1), end(2));
        let from_alice = alice.invite(&bob, n);
        let from_bob = bob.invite(&alice, n + 40);
        let (Some(State::Invited { digest: hers }), Some(State::Invited { digest: his })) =
            (alice.state(&bob), bob.state(&alice))
        else {
            panic!("two invites that wait");
        };
        let raw = |digest: &str| cesr::decode(digest).unwrap().1;
        let alice_is_lower = raw(&hers) < raw(&his);

        let at_bob = bob.take(&alice, &from_alice).unwrap();
        let at_alice = alice.take(&bob, &from_bob).unwrap();
        let (kept, mut winner, mut loser) = if alice_is_lower {
            assert_eq!(at_alice, Event::InviteIgnored { digest: his });
            assert_eq!(
                at_bob,
                Event::Invited {
                    digest: hers.clone(),
                    reply_path: vec![],
                }
            );
            (hers, alice, bob)
        } else {
            assert_eq!(at_bob, Event::InviteIgnored { digest: hers });
            assert_eq!(
                at_alice,
                Event::Invited {
                    digest: his.clone(),
                    reply_path: vec![],
                }
            );
            (his, bob, alice)
        };
        // The one whose invite was kept still waits; the other answers it.
        assert_eq!(
            winner.state(&loser),
            Some(State::Invited {
                digest: kept.clone()
            })
        );
        assert_eq!(
            loser.state(&winner),
            Some(State::Received {
                digest: kept.clone()
            })
        );
        let message = loser.accept(&winner);
        let Event::Accepted { digest, .. } = winner.take(&loser, &message).unwrap() else {
            panic!("an accept");
        };
        assert_eq!(digest, kept, "{n}");
        assert_eq!(winner.state(&loser), loser.state(&winner));
    }
}

#[test]
fn an_accept_is_taken_only_for_an_invite_of_ours_that_still_waits() {
    let why = "the accept answers no invite of ours that waits";
    let (mut alice, mut bob) = (end(1), end(2));
    let (alice_party, bob_party) = (party(1), party(2));
    let signers = [(0, &bob_party.signer)];
    let from_bob = sender(&bob_party, &signers);
    let some = digest("I", b"some invite").unwrap();
    let stray = |digest: &str| {
        accept(
            &from_bob,
            &alice_party.keys,
            digest,
            0,
            Suite::Hpke,
            &[5; 32],
        )
        .unwrap()
        .0
    };

    // No invite was sent.
    refused(alice.take(&bob, &stray(&some)), why);
    assert_eq!(alice.state(&bob), None);

    // An invite waits, and the accept names another.
    let first = alice.invite(&bob, 1);
    let waiting = alice.state(&bob);
    refused(alice.take(&bob, &stray(&some)), why);
    assert_eq!(alice.state(&bob), waiting);

    // A second invite is not made while the first waits.
    let signers = [(0, &alice_party.signer)];
    refused(
        alice.table.invite(
            &sender(&alice_party, &signers),
            &bob_party.keys,
            &[2; 16],
            0,
            Suite::Hpke,
            &[2; 32],
        ),
        "still waits: take it back with a decline first",
    );
    assert_eq!(alice.state(&bob), waiting);

    // The accept of an invite that was taken back, after a new one is out.
    bob.take(&alice, &first).unwrap();
    let old = bob.accept(&alice);
    alice.decline(&bob).unwrap();
    alice.invite(&bob, 2);
    let waiting = alice.state(&bob);
    refused(alice.take(&bob, &old), why);
    assert_eq!(alice.state(&bob), waiting);

    // An accept captured from a relationship that has ended, after the two form another.
    let (mut alice, mut bob, ..) = related();
    let signers = [(0, &bob.party.signer)];
    let Some(State::Both { digest, .. }) = alice.state(&bob) else {
        panic!("a relationship");
    };
    let captured = accept(
        &sender(&bob.party, &signers),
        &alice.party.keys,
        &digest,
        0,
        Suite::Hpke,
        &[5; 32],
    )
    .unwrap()
    .0;
    // It answers nothing while the relationship stands, either.
    refused(alice.take(&bob, &captured), why);
    let message = alice.decline(&bob).unwrap();
    bob.take(&alice, &message).unwrap();
    alice.invite(&bob, 3);
    refused(alice.take(&bob, &captured), why);

    // An accept from someone else than the one invited is not theirs to give.
    let carol = end(3);
    let signers = [(0, &carol.party.signer)];
    let Some(State::Invited { digest }) = alice.state(&bob) else {
        panic!("an invite that waits");
    };
    let from_carol = accept(
        &sender(&carol.party, &signers),
        &alice.party.keys,
        &digest,
        0,
        Suite::Hpke,
        &[5; 32],
    )
    .unwrap()
    .0;
    refused(alice.take(&carol, &from_carol), why);
    assert_eq!(alice.state(&carol), None);
}

#[test]
fn a_second_invite_changes_nothing_where_one_was_taken() {
    let (mut alice, mut bob) = (end(1), end(2));
    let first = alice.invite(&bob, 1);
    bob.take(&alice, &first).unwrap();
    let held = bob.state(&alice);

    // The same invite again, and a new one: her earlier invite still waits.
    let Event::InviteIgnored { .. } = bob.take(&alice, &first).unwrap() else {
        panic!("ignored");
    };
    let signers = [(0, &alice.party.signer)];
    let (second, _) = invite(
        &sender(&alice.party, &signers),
        &bob.party.keys,
        &[2; 16],
        0,
        Suite::Hpke,
        &[2; 32],
    )
    .unwrap();
    let Event::InviteIgnored { .. } = bob.take(&alice, &second).unwrap() else {
        panic!("ignored");
    };
    assert_eq!(bob.state(&alice), held);

    // Where the relationship stands, a replay of the invite that formed it changes nothing.
    let message = bob.accept(&alice);
    alice.take(&bob, &message).unwrap();
    let held = bob.state(&alice);
    for message in [&first, &second] {
        let Event::InviteIgnored { .. } = bob.take(&alice, message).unwrap() else {
            panic!("ignored");
        };
    }
    assert_eq!(bob.state(&alice), held);

    // Nor does either side invite again over it, or over an invite that waits for an answer.
    let signers = [(0, &bob.party.signer)];
    let from = sender(&bob.party, &signers);
    refused(
        bob.table
            .invite(&from, &alice.party.keys, &[3; 16], 0, Suite::Hpke, &[3; 32]),
        "already have a relationship",
    );
    let (mut carol, mut dave) = (end(3), end(4));
    let message = carol.invite(&dave, 1);
    dave.take(&carol, &message).unwrap();
    let signers = [(0, &dave.party.signer)];
    let from = sender(&dave.party, &signers);
    refused(
        dave.table
            .invite(&from, &carol.party.keys, &[3; 16], 0, Suite::Hpke, &[3; 32]),
        "accept or decline it",
    );
    refused(
        carol.table.accept(
            &sender(&carol.party, &[(0, &carol.party.signer)]),
            &dave.party.keys,
            0,
            Suite::Hpke,
            &[3; 32],
        ),
        "no invite of",
    );
}

#[test]
fn a_decline_ends_what_its_digest_names_and_nothing_else() {
    let why = "the decline names no digest of a relationship with its sender";

    // Bob declines an invite: both sides are as before it.
    let (mut alice, mut bob) = (end(1), end(2));
    let message = alice.invite(&bob, 1);
    bob.take(&alice, &message).unwrap();
    let message = bob.decline(&alice).unwrap();
    assert_eq!(bob.state(&alice), None);
    assert_eq!(
        alice.take(&bob, &message).unwrap(),
        Event::Ended { answer: None }
    );
    assert_eq!(alice.state(&bob), None);
    // The same decline again names nothing.
    refused(alice.take(&bob, &message), why);
    refused(bob.decline(&alice), "have no relationship");

    // Alice takes back an invite that was not answered: Bob removes it and owes no answer.
    let message = alice.invite(&bob, 2);
    bob.take(&alice, &message).unwrap();
    let message = alice.decline(&bob).unwrap();
    assert_eq!(
        bob.take(&alice, &message).unwrap(),
        Event::Ended { answer: None }
    );
    assert_eq!((alice.state(&bob), bob.state(&alice)), (None, None));

    // A relationship that stands is ended by either digest, and the other side answers.
    for by_reply in [false, true] {
        let (mut alice, mut bob, digest, reply_digest) = related();
        let signers = [(0, &alice.party.signer)];
        let from = sender(&alice.party, &signers);
        let named = if by_reply { &reply_digest } else { &digest };
        let message = decline(&from, &bob.party.keys, named, 0, Suite::Hpke, &[6; 32]).unwrap();
        let event = bob.take(&alice, &message).unwrap();
        assert_eq!(
            event,
            Event::Ended {
                answer: Some(digest.clone())
            }
        );
        assert_eq!(bob.state(&alice), None);
        // Application messages stop at once.
        let signers = [(0, &alice.party.signer)];
        let late = seal(
            &sender(&alice.party, &signers),
            &bob.party.keys,
            b"late",
            0,
            Suite::Hpke,
            &[9; 32],
        )
        .unwrap();
        refused(bob.take(&alice, &late), "has no relationship to");

        // Bob's answer ends Alice's side, which owes no answer in turn.
        let signers = [(0, &bob.party.signer)];
        let from = sender(&bob.party, &signers);
        let answer = decline(&from, &alice.party.keys, &digest, 0, Suite::Hpke, &[7; 32]);
        let event = alice.take(&bob, &answer.unwrap()).unwrap();
        // Alice's table still held the relationship: she had made her decline by hand.
        assert_eq!(
            event,
            Event::Ended {
                answer: Some(digest.clone())
            }
        );
        assert_eq!(alice.state(&bob), None);
    }

    // A decline with another digest ends nothing, whoever sends it.
    let (alice, mut bob, ..) = related();
    let held = bob.state(&alice);
    let other = digest("I", b"another relationship").unwrap();
    let signers = [(0, &alice.party.signer)];
    let from = sender(&alice.party, &signers);
    let message = decline(&from, &bob.party.keys, &other, 0, Suite::Hpke, &[6; 32]).unwrap();
    refused(bob.take(&alice, &message), why);
    assert_eq!(bob.state(&alice), held);

    // Carol knows the digest and has no relationship with Bob: hers ends nothing.
    let carol = end(3);
    let Some(State::Both { digest, .. }) = bob.state(&alice) else {
        panic!("a relationship");
    };
    let signers = [(0, &carol.party.signer)];
    let from = sender(&carol.party, &signers);
    let message = decline(&from, &bob.party.keys, &digest, 0, Suite::Hpke, &[6; 32]).unwrap();
    refused(bob.take(&carol, &message), why);
    assert_eq!(bob.state(&alice), held);
}

/// Alice's second identifier, and how a referral writes it.
fn second() -> (Party, Vid) {
    let new = party(11);
    let encryption = new.keys.encryption.clone().unwrap();
    let long = peer::long_form(&new.signer.public_key(), &encryption, "tsp://").unwrap();
    (new, Vid::new(&long).unwrap())
}

#[test]
fn a_referral_forms_a_second_relationship_beside_the_first() {
    let (mut alice, mut bob, ..) = related();
    let (alice_new, written) = second();
    let bob_new = party(12);
    let first = alice.state(&bob);

    let signers = [(0, &alice.party.signer)];
    let new_signers = [(0, &alice_new.signer)];
    let new_sender = sender(&alice_new, &new_signers);
    let introduction = Introduction {
        signer: &new_sender,
        written: &written,
    };
    let message = alice
        .table
        .refer(
            &sender(&alice.party, &signers),
            &introduction,
            &bob.party.keys,
            &[4; 16],
            0,
            Suite::Hpke,
            &[4; 32],
        )
        .unwrap();

    // Bob learns the new identifier in the form he can resolve, and the referral waits.
    let Event::Referred { digest, new, .. } = bob.take(&alice, &message).unwrap() else {
        panic!("a referral");
    };
    assert_eq!(new, alice_new.keys.vid);
    let Some(Pending::Received { referral, .. }) = bob.table.records.referral(&digest).unwrap()
    else {
        panic!("a referral that waits");
    };
    assert_eq!(referral.vid, written);
    let resolved = peer::resolve(referral.vid.as_str()).unwrap();
    assert_eq!(resolved, alice_new.keys);

    // A store that outlives the program keeps the referral by its parts. What it gives back
    // is the same referral, and it is the one the rest of this test answers.
    let (signed, signatures) = referral.signed();
    let kept =
        openkeri_tsp::Referral::kept(referral.vid.clone(), signed.to_vec(), signatures.to_vec());
    assert_eq!(kept, referral);
    let Some(Pending::Received {
        local,
        remote,
        reply_path,
        ..
    }) = bob.table.records.referral(&digest).unwrap()
    else {
        panic!("a referral that waits");
    };
    let again = Pending::Received {
        local,
        remote,
        referral: kept,
        reply_path,
    };
    bob.table
        .records
        .set_referral(&digest, Some(again))
        .unwrap();

    // He does not accept it for keys that did not sign it.
    let signers = [(0, &bob_new.signer)];
    let from = sender(&bob_new, &signers);
    let forged = Keys {
        vid: alice_new.keys.vid.clone(),
        ..alice.party.keys.clone()
    };
    refused(
        bob.table
            .accept_referral(&digest, &from, &forged, 0, Suite::Hpke, &[5; 32]),
        "the signature of key 0 does not verify",
    );
    refused(
        bob.table
            .accept_referral(&digest, &from, &alice.party.keys, 0, Suite::Hpke, &[5; 32]),
        "the referral introduces",
    );
    let other = digest_of(b"no referral");
    refused(
        bob.table
            .accept_referral(&other, &from, &resolved, 0, Suite::Hpke, &[5; 32]),
        "no referral of theirs waits under that digest",
    );

    // He accepts from an identifier of his choice, to the new one.
    let message = bob
        .table
        .accept_referral(&digest, &from, &resolved, 0, Suite::Hpke, &[5; 32])
        .unwrap();
    assert_eq!(bob.table.records.referral(&digest).unwrap(), None);

    // The accept comes to Alice's new identifier from one she has not seen.
    let message = Message::parse(&message).unwrap();
    assert_eq!(message.sender(), &bob_new.keys.vid);
    assert_eq!(message.receiver(), Some(&alice_new.keys.vid));
    let event = alice
        .table
        .receive(&message, &bob_new.keys, &alice_new.receiver())
        .unwrap();
    let Event::Accepted {
        digest: named,
        reply_digest,
    } = event
    else {
        panic!("an accept");
    };
    assert_eq!(named, digest);
    assert_eq!(alice.table.records.referral(&digest).unwrap(), None);

    // The new relationship stands in both directions, and the first is as it was.
    let both = Some(State::Both {
        digest,
        reply_digest,
    });
    let of = |table: &Table<Memory>, local: &Party, remote: &Party| {
        table
            .records
            .state(&local.keys.vid, &remote.keys.vid)
            .unwrap()
    };
    assert_eq!(of(&alice.table, &alice_new, &bob_new), both);
    assert_eq!(of(&bob.table, &bob_new, &alice_new), both);
    assert_eq!(alice.state(&bob), first);
    assert_eq!(bob.state(&alice), first);
    // The same accept again answers nothing.
    refused(
        alice
            .table
            .receive(&message, &bob_new.keys, &alice_new.receiver()),
        "the accept answers no invite of ours that waits",
    );

    let body = alice
        .table
        .seal(
            &new_sender,
            &bob_new.keys,
            b"in parallel",
            0,
            Suite::Hpke,
            &[8; 32],
        )
        .unwrap();
    let event = bob.table.receive(
        &Message::parse(&body).unwrap(),
        &alice_new.keys,
        &bob_new.receiver(),
    );
    assert_eq!(application(event), b"in parallel");
}

fn digest_of(bytes: &[u8]) -> String {
    digest("I", bytes).unwrap()
}

#[test]
fn a_referral_needs_a_relationship_that_stands_and_can_be_declined() {
    let (alice_new, written) = second();
    let new_signers = [(0, &alice_new.signer)];
    let new_sender = sender(&alice_new, &new_signers);
    let introduction = Introduction {
        signer: &new_sender,
        written: &written,
    };
    let refer = |alice: &mut End, bob: &End| {
        let signers = [(0, &alice.party.signer)];
        let from = sender(&alice.party, &signers);
        alice.table.refer(
            &from,
            &introduction,
            &bob.party.keys,
            &[4; 16],
            0,
            Suite::Hpke,
            &[4; 32],
        )
    };

    // Alice makes none before the relationship stands in both directions.
    let (mut alice, mut bob) = (end(1), end(2));
    refused(refer(&mut alice, &bob), "stands in both directions");
    let message = alice.invite(&bob, 1);
    bob.take(&alice, &message).unwrap();
    refused(refer(&mut alice, &bob), "stands in both directions");

    // Bob takes none over an invite he has not answered: one made by hand, as the functions
    // of the crate make it.
    let signers = [(0, &alice.party.signer)];
    let (message, _) = openkeri_tsp::refer(
        &sender(&alice.party, &signers),
        &introduction,
        &bob.party.keys,
        &[4; 16],
        0,
        Suite::Hpke,
        &[4; 32],
    )
    .unwrap();
    refused(bob.take(&alice, &message), "stands in both directions");

    // A referral whose signers are not the new identifier's is not made.
    let wrong = Introduction {
        signer: &new_sender,
        written: alice.vid(),
    };
    refused(
        openkeri_tsp::refer(
            &sender(&alice.party, &signers),
            &wrong,
            &bob.party.keys,
            &[4; 16],
            0,
            Suite::Hpke,
            &[4; 32],
        ),
        "the referral would introduce",
    );

    // Over a relationship that stands, Bob declines the referral: it is removed on both
    // sides, and the relationship it came over stays.
    let (mut alice, mut bob, ..) = related();
    let first = alice.state(&bob);
    let message = refer(&mut alice, &bob).unwrap();
    let Event::Referred { digest, .. } = bob.take(&alice, &message).unwrap() else {
        panic!("a referral");
    };
    assert!(alice.table.records.referral(&digest).unwrap().is_some());
    let signers = [(0, &bob.party.signer)];
    let from = sender(&bob.party, &signers);
    let carol = end(3);
    refused(
        bob.table
            .decline_referral(&digest, &from, &carol.party.keys, 0, Suite::Hpke, &[5; 32]),
        "no referral of theirs waits under that digest for this pair",
    );
    let message = bob
        .table
        .decline_referral(&digest, &from, &alice.party.keys, 0, Suite::Hpke, &[5; 32])
        .unwrap();
    assert_eq!(bob.table.records.referral(&digest).unwrap(), None);
    assert_eq!(
        alice.take(&bob, &message).unwrap(),
        Event::Ended { answer: None }
    );
    assert_eq!(alice.table.records.referral(&digest).unwrap(), None);
    assert_eq!(alice.state(&bob), first);
    assert_eq!(bob.state(&alice), first);
}

/// The digest of an invite or an accept made by hand: over the head, the fields before the
/// digest, 33 bytes of `#`, and the fields after it up to the padding.
fn digest_by_hand(before: &str, after: &str) -> String {
    let mut input = cesr::to_binary(before).unwrap();
    input.extend([0x23; 33]);
    input.extend(cesr::to_binary(after).unwrap());
    digest("I", &input).unwrap()
}

/// An invite from Alice to Bob built by hand and sealed: `change` gets the fields after the
/// sender field, as a good invite has them, and gives what the message will have.
fn invite_by_hand(alice: &End, bob: &End, change: impl Fn(Vec<String>) -> Vec<String>) -> String {
    let head = head(alice.vid().as_str(), bob.vid().as_str());
    let start = format!("XRFI{}", bytes(alice.vid().as_str().as_bytes()));
    let nonce = cesr::encode("0A", &[3; 16]).unwrap();
    let digest = digest_by_hand(&format!("{head}{start}"), &format!("{nonce}-JAA-JAA"));
    let fields = change(vec![
        digest,
        nonce,
        "-JAA".into(),
        "-JAA".into(),
        "4BAA".into(),
    ]);
    let payload = group('Z', &format!("{start}{}", fields.concat()));
    signed(
        &format!("{head}{}", hpke(&head, &payload, &bob.party)),
        &alice.party.signer,
    )
}

/// A change to the fields of an invite made by hand.
type Change = dyn Fn(Vec<String>) -> Vec<String>;

#[test]
fn an_invite_is_held_to_its_layout_and_to_its_own_digest() {
    let (alice, mut bob) = (end(1), end(2));
    let mut take = |change: &Change| {
        let result = bob.take_text(&alice, &invite_by_hand(&alice, &bob, change));
        assert!(result.is_err() || bob.state(&alice).is_some());
        let state = bob.state(&alice);
        bob.table.records = Memory::default();
        (result, state)
    };

    // As the crate's own functions make it, it is taken.
    let (event, state) = take(&|fields| fields);
    assert!(matches!(event.unwrap(), Event::Invited { .. }));
    assert!(matches!(state, Some(State::Received { .. })));

    let cases: [(&str, &Change); 12] = [
        // The digest is of another message, or of this one with another nonce.
        ("is not the digest of this message", &|mut f| {
            f[0] = digest_of(b"another message");
            f
        }),
        ("is not the digest of this message", &|mut f| {
            f[1] = cesr::encode("0A", &[4; 16]).unwrap();
            f
        }),
        // A digest of a function the protocol does not name, and a field that is no digest.
        (
            "the digest is SHA2-256 (I) or Blake2b-256 (F), not 'E'",
            &|mut f| {
                f[0] = digest("E", b"blake3").unwrap();
                f
            },
        ),
        (
            "the digest is SHA2-256 (I) or Blake2b-256 (F), not '0A'",
            &|mut f| {
                f.remove(0);
                f
            },
        ),
        // The nonce is 128 bits under its code.
        ("the nonce is 128 bits under the code 0A", &|mut f| {
            f[1] = cesr::encode("A", &[4; 32]).unwrap();
            f
        }),
        // The reply path and the referral are lists, whole and of identifiers.
        ("the reply path starts with the count code -J", &|mut f| {
            f[2] = "-AAA".into();
            f
        }),
        ("the referral starts with the count code -J", &|mut f| {
            f[3] = "-AAA".into();
            f
        }),
        (
            "the referral ends before what its count code counts",
            &|mut f| {
                f[3] = "-JAD".into();
                f
            },
        ),
        ("the reply path has an empty identifier", &|mut f| {
            f[2] = "-JAB4BAA".into();
            f
        }),
        ("the referral has an empty identifier", &|mut f| {
            f[3] = "-JAB4BAA".into();
            f
        }),
        // The padding ends the payload.
        (
            "the padding field ends the payload, and more follows it",
            &|mut f| {
                f.push("4BAA".into());
                f
            },
        ),
        (
            "the padding field is a primitive of the B family",
            &|mut f| {
                f[4] = cesr::encode("0A", &[0; 16]).unwrap();
                f
            },
        ),
    ];
    for (why, change) in cases {
        let (result, state) = take(change);
        refused(result, why);
        assert_eq!(state, None, "{why}");
    }
}

#[test]
fn an_invite_that_asks_for_a_routed_answer_is_taken_with_its_reply_path() {
    let (alice, mut bob) = (end(1), end(2));
    let hop = bytes(b"did:example:hop");
    let path = group('J', &hop);
    let head = head(alice.vid().as_str(), bob.vid().as_str());
    let start = format!("XRFI{}", bytes(alice.vid().as_str().as_bytes()));
    let nonce = cesr::encode("0A", &[3; 16]).unwrap();
    // The reply path is in the digest with its code and count.
    let digest = digest_by_hand(&format!("{head}{start}"), &format!("{nonce}{path}-JAA"));
    let payload = group('Z', &format!("{start}{digest}{nonce}{path}-JAA4BAA"));
    let text = signed(
        &format!("{head}{}", hpke(&head, &payload, &bob.party)),
        &alice.party.signer,
    );

    let message = Message::parse_text(&text).unwrap();
    let opened = message
        .open(&alice.party.keys, Some(&bob.party.receiver()))
        .unwrap();
    let read = opened.invite().unwrap();
    assert_eq!(read.digest, digest);
    assert_eq!(read.reply_path, [Vid::new("did:example:hop").unwrap()]);

    // The table takes it, gives the path, and keeps it until a route of Bob's own is set.
    let path = vec![Vid::new("did:example:hop").unwrap()];
    assert_eq!(
        bob.take_text(&alice, &text).unwrap(),
        Event::Invited {
            digest: digest.clone(),
            reply_path: path.clone(),
        }
    );
    assert_eq!(bob.state(&alice), Some(State::Received { digest }));
    assert_eq!(
        bob.table.records.path(bob.vid(), alice.vid()).unwrap(),
        Some(Path::Reply { hops: path })
    );
}

#[test]
fn an_accept_and_a_decline_are_held_to_their_layouts() {
    let (mut alice, bob) = (end(1), end(2));
    alice.invite(&bob, 1);
    let Some(State::Invited { digest }) = alice.state(&bob) else {
        panic!("an invite that waits");
    };
    let head = head(bob.vid().as_str(), alice.vid().as_str());
    let (alice_party, bob_party) = (party(1), party(2));
    let from_bob = |kind: &str, fields: &str| {
        let start = format!("{kind}{}", bytes(bob.vid().as_str().as_bytes()));
        let payload = group('Z', &format!("{start}{fields}"));
        signed(
            &format!("{head}{}", hpke(&head, &payload, &alice_party)),
            &bob_party.signer,
        )
    };
    let start = format!("XRFA{}", bytes(bob.vid().as_str().as_bytes()));
    let reply = digest_by_hand(&format!("{head}{start}{digest}"), "");

    // The reply digest is the accept's own.
    let other = digest_of(b"another");
    refused(
        alice.take_text(&bob, &from_bob("XRFA", &format!("{digest}{other}4BAA"))),
        "the reply digest of the accept is not the digest of this message",
    );
    refused(
        alice.take_text(&bob, &from_bob("XRFA", &format!("{digest}4BAA"))),
        "the reply digest is SHA2-256 (I) or Blake2b-256 (F), not '4B'",
    );
    refused(
        alice.take_text(&bob, &from_bob("XRFA", &format!("{digest}{reply}4BAA4BAA"))),
        "the padding field ends the payload, and more follows it",
    );
    refused(
        alice.take_text(&bob, &from_bob("XRFD", "4BAA")),
        "the digest is SHA2-256 (I) or Blake2b-256 (F), not '4B'",
    );
    refused(
        alice.take_text(&bob, &from_bob("XRFD", &format!("{digest}{digest}"))),
        "the padding field is a primitive of the B family",
    );
    assert_eq!(
        alice.state(&bob),
        Some(State::Invited {
            digest: digest.clone()
        })
    );

    // As the text writes it, the accept made by hand is taken.
    let event = alice.take_text(&bob, &from_bob("XRFA", &format!("{digest}{reply}4BAA")));
    assert_eq!(
        event.unwrap(),
        Event::Accepted {
            digest,
            reply_digest: reply
        }
    );
}

#[test]
fn a_relationship_message_in_the_clear_is_refused() {
    let (mut alice, mut bob, digest, _) = related();
    let head = head(alice.vid().as_str(), bob.vid().as_str());
    let held = bob.state(&alice);

    // A decline in the clear, signed by the one who could send it sealed.
    let payload = group('Z', &format!("XRFD4BAA{digest}4BAA"));
    let text = signed(&format!("{head}{payload}"), &alice.party.signer);
    refused(
        bob.take_text(&alice, &text),
        "a message of type XRFD comes sealed, and this one is in the clear",
    );
    assert_eq!(bob.state(&alice), held);

    // So is a generic control message in the clear.
    let field = bytes(alice.vid().as_str().as_bytes());
    let payload = group('Z', &format!("XCTL{field}4BAA{}", group('A', &bytes(b"x"))));
    let text = signed(&format!("{head}{payload}"), &alice.party.signer);
    refused(
        bob.take_text(&alice, &text),
        "a message of type XCTL comes sealed, and this one is in the clear",
    );
    assert_eq!(bob.state(&alice), held);

    // A message Bob cannot verify changes nothing either: it is signed by someone else.
    let carol = end(3);
    let signers = [(0, &carol.party.signer)];
    let forged = openkeri_tsp::Sender {
        keys: &alice.party.keys,
        signers: &signers,
    };
    refused(
        decline(&forged, &bob.party.keys, &digest, 0, Suite::Hpke, &[6; 32]),
        "is not the key",
    );
    let message = alice.decline(&bob).unwrap();
    let mut bytes = message.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert!(bob.take(&alice, &bytes).is_err());
    assert_eq!(bob.state(&alice), held);
    // And the one she did send ends it.
    assert!(matches!(
        bob.take(&alice, &message).unwrap(),
        Event::Ended { .. }
    ));
}

#[test]
fn a_padding_message_is_discarded_with_or_without_a_relationship() {
    let (alice, mut bob) = (end(1), end(2));
    let signers = [(0, &alice.party.signer)];
    let from = sender(&alice.party, &signers);
    for (pad, suite) in [(0, Suite::Hpke), (1, Suite::SealedBox), (500, Suite::Hpke)] {
        let message = padding(&from, &bob.party.keys, &[7; 16], pad, suite, &[7; 32]).unwrap();
        assert_eq!(bob.take(&alice, &message).unwrap(), Event::Padding);
        // It has a nonce and padding and nothing to give.
        let opened = Message::parse(&message)
            .unwrap()
            .open(&alice.party.keys, Some(&bob.party.receiver()))
            .unwrap();
        opened.padding().unwrap();
        refused(opened.application(), "type XPAD is not the application's");
        refused(opened.invite(), "type XPAD is not an invite");
    }
    assert_eq!(bob.state(&alice), None);

    // One with a field after the padding is refused.
    let head = head(alice.vid().as_str(), bob.vid().as_str());
    let field = bytes(alice.vid().as_str().as_bytes());
    let nonce = cesr::encode("0A", &[3; 16]).unwrap();
    let payload = group('Z', &format!("XPAD{field}{nonce}4BAA4BAA"));
    let text = signed(
        &format!("{head}{}", hpke(&head, &payload, &bob.party)),
        &alice.party.signer,
    );
    refused(
        bob.take_text(&alice, &text),
        "the padding field ends the payload, and more follows it",
    );
}

#[test]
fn relationship_messages_under_the_sealed_box_have_blake2b_digests_and_both_are_read() {
    let (mut alice, mut bob) = (end(1), end(2));
    let alice_party = party(1);
    let signers = [(0, &alice_party.signer)];
    let from = sender(&alice_party, &signers);
    let message = alice
        .table
        .invite(
            &from,
            &bob.party.keys,
            &[1; 16],
            300,
            Suite::SealedBox,
            &[1; 32],
        )
        .unwrap();
    let Event::Invited { digest, .. } = bob.take(&alice, &message).unwrap() else {
        panic!("an invite");
    };
    assert!(digest.starts_with('F'), "{digest}");
    // The accept goes back under HPKE, with a digest of the other function beside hers.
    let message = bob.accept(&alice);
    let Event::Accepted {
        digest: named,
        reply_digest,
    } = alice.take(&bob, &message).unwrap()
    else {
        panic!("an accept");
    };
    assert_eq!(named, digest);
    assert!(reply_digest.starts_with('I'), "{reply_digest}");
    assert_eq!(alice.state(&bob), bob.state(&alice));

    // The padding is not in the digest: the same invite with other padding has the same one.
    let with = |pad| {
        invite(
            &from,
            &bob.party.keys,
            &[1; 16],
            pad,
            Suite::SealedBox,
            &[1; 32],
        )
        .unwrap()
        .1
    };
    assert_eq!(with(0), digest);
    assert_eq!(with(7), digest);
    // Another nonce, or the other direction, gives another digest.
    let (_, other) = invite(
        &from,
        &bob.party.keys,
        &[2; 16],
        0,
        Suite::SealedBox,
        &[1; 32],
    )
    .unwrap();
    assert_ne!(other, digest);
}

#[test]
fn identifiers_with_several_keys_form_a_relationship_under_their_thresholds() {
    // Two identifiers with three keys each, any two of which sign.
    let group_of = |n: u8, name: &str| {
        let signers: Vec<_> = (0..3)
            .map(|i| openkeri::keys::Signer::from_seed(&[n + i; 32], true))
            .collect();
        let first = &signers[0];
        let encryption = openkeri::cipher::public_from_signing_key(&first.public_key()).unwrap();
        let seed = cesr::encode("A", &[n; 32]).unwrap();
        let keys = Keys {
            vid: Vid::new(name).unwrap(),
            signing: signers.iter().map(|s| s.public_key()).collect(),
            threshold: Threshold::from_json(&serde_json::json!(["1/2", "1/2", "1/2"])).unwrap(),
            encryption: Some(encryption),
        };
        let private = openkeri::cipher::private_from_seed(&seed)
            .unwrap()
            .to_string();
        (keys, signers, private)
    };
    let (a_keys, a_signers, a_private) = group_of(30, "urn:keri:EAlice");
    let (b_keys, b_signers, b_private) = group_of(40, "urn:keri:EBob");
    let (mut a_table, mut b_table) = (Table::<Memory>::default(), Table::<Memory>::default());
    let a_two = [(0, &a_signers[0]), (2, &a_signers[2])];
    let b_two = [(1, &b_signers[1]), (2, &b_signers[2])];
    let a = openkeri_tsp::Sender {
        keys: &a_keys,
        signers: &a_two,
    };
    let b = openkeri_tsp::Sender {
        keys: &b_keys,
        signers: &b_two,
    };
    let a_receiver = openkeri_tsp::Receiver {
        keys: &a_keys,
        private: &a_private,
    };
    let b_receiver = openkeri_tsp::Receiver {
        keys: &b_keys,
        private: &b_private,
    };

    // One signature of three does not make an invite, and one made by hand is not taken.
    let a_one = [(0, &a_signers[0])];
    let alone = openkeri_tsp::Sender {
        keys: &a_keys,
        signers: &a_one,
    };
    refused(
        a_table.invite(&alone, &b_keys, &[1; 16], 0, Suite::Hpke, &[1; 32]),
        "the signers do not meet the threshold",
    );
    assert_eq!(
        a_table.records.state(&a_keys.vid, &b_keys.vid).unwrap(),
        None
    );

    let message = a_table
        .invite(&a, &b_keys, &[1; 16], 0, Suite::Hpke, &[1; 32])
        .unwrap();
    let message = Message::parse(&message).unwrap();
    assert!(matches!(
        b_table.receive(&message, &a_keys, &b_receiver).unwrap(),
        Event::Invited { .. }
    ));
    let message = b_table
        .accept(&b, &a_keys, 0, Suite::Hpke, &[2; 32])
        .unwrap();
    let message = Message::parse(&message).unwrap();
    assert!(matches!(
        a_table.receive(&message, &b_keys, &a_receiver).unwrap(),
        Event::Accepted { .. }
    ));
    assert_eq!(
        a_table.records.state(&a_keys.vid, &b_keys.vid).unwrap(),
        b_table.records.state(&b_keys.vid, &a_keys.vid).unwrap()
    );
}

#[test]
fn a_did_peer_is_introduced_by_its_long_form_and_known_by_its_short_form_after() {
    let why = "the long form of a did:peer:4 names the sender only in the invite or the accept";
    let (mut alice, mut bob) = (end(1), end(2));
    // Alice's keys under her long form, which Bob resolves from the envelope.
    let encryption = alice.party.keys.encryption.clone().unwrap();
    let long = peer::long_form(&alice.party.signer.public_key(), &encryption, "tsp://").unwrap();
    let introduced = Keys {
        vid: Vid::new(&long).unwrap(),
        ..alice.party.keys.clone()
    };
    let signers = [(0, &alice.party.signer)];
    let by_long_form = openkeri_tsp::Sender {
        keys: &introduced,
        signers: &signers,
    };

    let message = alice
        .table
        .invite(
            &by_long_form,
            &bob.party.keys,
            &[1; 16],
            0,
            Suite::Hpke,
            &[1; 32],
        )
        .unwrap();
    let parsed = Message::parse(&message).unwrap();
    assert_eq!(parsed.sender(), &introduced.vid);
    let resolved = peer::resolve(parsed.sender().as_str()).unwrap();
    assert_eq!(resolved, alice.party.keys);

    // The payload names both: the identifier, and the form the envelope wrote.
    let opened = parsed.open(&resolved, Some(&bob.party.receiver())).unwrap();
    assert_eq!(opened.sender, alice.party.keys.vid);
    assert_eq!(opened.written, introduced.vid);
    // The digest is over the envelope as it is written.
    let read = opened.invite().unwrap();

    // Both keep the relationship under the short form.
    let event = bob.table.receive(&parsed, &resolved, &bob.party.receiver());
    assert_eq!(
        event.unwrap(),
        Event::Invited {
            digest: read.digest.clone(),
            reply_path: vec![],
        }
    );
    let held = Some(State::Received {
        digest: read.digest.clone(),
    });
    assert_eq!(bob.state(&alice), held);
    assert_eq!(
        alice.state(&bob),
        Some(State::Invited {
            digest: read.digest
        })
    );

    // Another identifier's keys do not open it: the long form resolves to Alice alone.
    let carol = end(3);
    refused(
        parsed
            .open(&carol.party.keys, Some(&bob.party.receiver()))
            .map(|_| ()),
        "and the keys are those of",
    );

    // No other message is written with the long form, by the table or without it.
    refused(
        alice.table.seal(
            &by_long_form,
            &bob.party.keys,
            b"x",
            0,
            Suite::Hpke,
            &[2; 32],
        ),
        why,
    );
    refused(
        alice
            .table
            .decline(&by_long_form, &bob.party.keys, 0, Suite::Hpke, &[2; 32]),
        why,
    );
    let direct = seal(
        &by_long_form,
        &bob.party.keys,
        b"x",
        0,
        Suite::Hpke,
        &[2; 32],
    )
    .unwrap();
    refused(bob.take(&alice, &direct), why);
    let direct = decline(&by_long_form, &bob.party.keys, "", 0, Suite::Hpke, &[2; 32]);
    if let Ok(direct) = direct {
        refused(bob.take(&alice, &direct), why);
    }
    let direct = sign(&by_long_form, Some(bob.vid()), b"x", 0).unwrap();
    refused(bob.take(&alice, &direct), why);
    assert_eq!(bob.state(&alice), held);

    // Keys that the caller has under the long form change none of this: the sender is its
    // short form all the same, and the long form is read where it was before and no further.
    let opened = parsed
        .open(&introduced, Some(&bob.party.receiver()))
        .unwrap();
    assert_eq!(opened.sender, alice.party.keys.vid);
    let parsed_direct = Message::parse(&direct).unwrap();
    refused(parsed_direct.open(&introduced, None).map(|_| ()), why);
    let event = bob
        .table
        .receive(&parsed_direct, &introduced, &bob.party.receiver());
    refused(event, why);
    assert_eq!(bob.state(&alice), held);

    // Bob's accept may introduce him the same way, and Alice keeps him under his short form.
    let encryption = bob.party.keys.encryption.clone().unwrap();
    let long = peer::long_form(&bob.party.signer.public_key(), &encryption, "tsp://").unwrap();
    let introduced = Keys {
        vid: Vid::new(&long).unwrap(),
        ..bob.party.keys.clone()
    };
    let signers = [(0, &bob.party.signer)];
    let by_long_form = openkeri_tsp::Sender {
        keys: &introduced,
        signers: &signers,
    };
    let message = bob
        .table
        .accept(&by_long_form, &alice.party.keys, 0, Suite::Hpke, &[3; 32])
        .unwrap();
    assert!(matches!(
        alice.take(&bob, &message).unwrap(),
        Event::Accepted { .. }
    ));
    assert_eq!(alice.state(&bob), bob.state(&alice));
    assert!(matches!(alice.state(&bob), Some(State::Both { .. })));
}

#[test]
fn a_generic_control_message_is_taken_under_a_relationship_and_held_to_its_layout() {
    let (alice, mut bob) = (end(1), end(2));
    let signers = [(0, &alice.party.signer)];
    let from = sender(&alice.party, &signers);
    let body = b"what the two ends agree it means";

    // Before any invite the table makes none and takes none.
    refused(
        alice
            .table
            .seal_control(&from, &bob.party.keys, body, 0, Suite::Hpke, &[31; 32]),
        "has not invited",
    );
    let early = openkeri_tsp::seal_control(&from, &bob.party.keys, body, 0, Suite::Hpke, &[31; 32])
        .unwrap();
    refused(bob.take(&alice, &early), "no invite of theirs was taken");
    assert_eq!(bob.state(&alice), None);

    let (alice, mut bob, ..) = related();
    let signers = [(0, &alice.party.signer)];
    let from = sender(&alice.party, &signers);
    let held = bob.state(&alice);
    for (suite, pad) in [(Suite::Hpke, 0), (Suite::SealedBox, 7)] {
        let message = alice
            .table
            .seal_control(&from, &bob.party.keys, body, pad, suite, &[32; 32])
            .unwrap();
        // It is its own type: the reader of an application message refuses it, and the
        // reader of a control message refuses an application message.
        let parsed = Message::parse(&message).unwrap();
        let payload = parsed
            .open(&alice.party.keys, Some(&bob.party.receiver()))
            .unwrap();
        assert_eq!(payload.kind, openkeri_tsp::Kind::Control);
        assert_eq!(&payload.control().unwrap()[..], body);
        refused(
            payload.application().map(|_| ()),
            "type XCTL is not the application's",
        );
        let event = bob.take(&alice, &message).unwrap();
        assert_eq!(event, Event::Control(body.to_vec().into()));
        assert_eq!(bob.state(&alice), held);
    }
    let said = alice.say(&bob, body).unwrap();
    let parsed = Message::parse(&said).unwrap();
    let payload = parsed
        .open(&alice.party.keys, Some(&bob.party.receiver()))
        .unwrap();
    refused(
        payload.control().map(|_| ()),
        "type XSCS is not a generic control payload",
    );

    // The body is one group around exactly one primitive of bytes, after the padding field.
    let head = head(alice.vid().as_str(), bob.vid().as_str());
    let field = bytes(alice.vid().as_str().as_bytes());
    let one = bytes(b"x");
    for (fields, why) in [
        (String::new(), "the text ends inside a primitive"),
        ("4BAA".to_string(), "does not start with a count code"),
        (
            format!("4BAA{}", group('A', &format!("{one}{one}"))),
            "one primitive, and more follows it",
        ),
        (
            format!("4BAA{}", group('A', "")),
            "the text ends inside a primitive",
        ),
        (
            format!("4BAA{}{one}", group('A', &one)),
            "the count code of the control payload's bytes counts 2 groups, and 4 follow it",
        ),
        (
            group('A', &one).to_string(),
            "a count code where a primitive is expected",
        ),
    ] {
        let payload = group('Z', &format!("XCTL{field}{fields}"));
        let text = signed(
            &format!("{head}{}", hpke(&head, &payload, &bob.party)),
            &alice.party.signer,
        );
        refused(bob.take_text(&alice, &text), why);
        assert_eq!(bob.state(&alice), held);
    }
}
