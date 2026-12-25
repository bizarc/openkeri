//! Properties over generated messages: what is made opens to what went in, and a message
//! changed in any way is refused.

mod common;

use common::*;
use openkeri::keys::Signer;
use openkeri::threshold::Threshold;
use openkeri_tsp::{
    accept, decline, invite, invite_nested, nest, padding, peer, route, seal, sign, Event, Keys,
    Kind, Memory, Message, Relationships, Sender, State, Suite, Table, Vid, MAX_HOPS,
};
use proptest::prelude::*;

/// An identifier with `count` keys, of which `need` sign.
fn group(count: usize, need: u64) -> (Keys, Vec<Signer>) {
    let signers: Vec<Signer> = (0..count)
        .map(|n| Signer::from_seed(&[50 + n as u8; 32], true))
        .collect();
    let keys = Keys {
        vid: Vid::new("urn:test:group").unwrap(),
        signing: signers.iter().map(Signer::public_key).collect(),
        threshold: Threshold::Simple(need),
        encryption: None,
    };
    (keys, signers)
}

/// How a generated message is protected: 0 and 1 are the two ciphers, 2 is signed only.
fn make(sender: &Sender, to: &Party, body: &[u8], pad: usize, how: u8, once: &[u8; 32]) -> Vec<u8> {
    match how {
        0 => seal(sender, &to.keys, body, pad, Suite::Hpke, once),
        1 => seal(sender, &to.keys, body, pad, Suite::SealedBox, once),
        _ => sign(sender, Some(&to.keys.vid), body, pad),
    }
    .unwrap()
}

/// A message from Alice to Bob that the properties below change.
fn sample(how: u8) -> (Party, Party, Vec<u8>) {
    let (alice, bob) = (party(1), party(2));
    let signers = [(0, &alice.signer)];
    let message = make(
        &sender(&alice, &signers),
        &bob,
        b"a message to change",
        4,
        how,
        &[9; 32],
    );
    (alice, bob, message)
}

fn opens(message: &[u8], alice: &Party, bob: &Party) -> bool {
    Message::parse(message)
        .and_then(|m| m.open(&alice.keys, Some(&bob.receiver())))
        .and_then(|p| p.application())
        .is_ok()
}

/// A relationship message from Alice to Bob, by `kind`: an invite, an accept, a decline, a
/// padding message. Bob's table is as it must be for the message to be taken.
fn relationship_sample(kind: u8, suite: Suite) -> (Party, Party, Table<Memory>, Vec<u8>) {
    let (alice, bob) = (party(1), party(2));
    let mut table = Table::<Memory>::default();
    let signers = [(0, &alice.signer)];
    let from_alice = sender(&alice, &signers);
    let bob_signers = [(0, &bob.signer)];
    let from_bob = sender(&bob, &bob_signers);
    let state =
        |table: &Table<Memory>| table.records.state(&bob.keys.vid, &alice.keys.vid).unwrap();
    let message = match kind {
        0 => {
            invite(&from_alice, &bob.keys, &[3; 16], 4, suite, &[9; 32])
                .unwrap()
                .0
        }
        1 | 2 => {
            // Bob invites, and Alice answers.
            table
                .invite(&from_bob, &alice.keys, &[3; 16], 0, suite, &[8; 32])
                .unwrap();
            let Some(State::Invited { digest }) = state(&table) else {
                panic!("an invite")
            };
            if kind == 1 {
                accept(&from_alice, &bob.keys, &digest, 4, suite, &[9; 32])
                    .unwrap()
                    .0
            } else {
                decline(&from_alice, &bob.keys, &digest, 4, suite, &[9; 32]).unwrap()
            }
        }
        _ => padding(&from_alice, &bob.keys, &[3; 16], 4, suite, &[9; 32]).unwrap(),
    };
    (alice, bob, table, message)
}

fn takes(
    table: &mut Table<Memory>,
    message: &[u8],
    alice: &Party,
    bob: &Party,
) -> openkeri_tsp::Result<Event> {
    table.receive(&Message::parse(message)?, &alice.keys, &bob.receiver())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Whatever the nonce, the padding and the ciphers, the two sides hold the same digests,
    /// and each reads what the other sends.
    #[test]
    fn a_relationship_formed_from_any_invite_stands_the_same_on_both_sides(
        nonce in any::<[u8; 16]>(),
        once in any::<[u8; 32]>(),
        pads in (0usize..300, 0usize..300),
        sealed in (any::<bool>(), any::<bool>()),
        body in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let suite = |sealed| if sealed { Suite::SealedBox } else { Suite::Hpke };
        let (alice, bob) = (party(1), party(2));
        let (mut hers, mut his) = (Table::<Memory>::default(), Table::<Memory>::default());
        let signers = [(0, &alice.signer)];
        let from_alice = sender(&alice, &signers);
        let bob_signers = [(0, &bob.signer)];
        let from_bob = sender(&bob, &bob_signers);

        let message = hers.invite(&from_alice, &bob.keys, &nonce, pads.0, suite(sealed.0), &once).unwrap();
        prop_assert_eq!(message.len() % 3, 0);
        let event = takes(&mut his, &message, &alice, &bob).unwrap();
        let Event::Invited { digest, .. } = event else { panic!("an invite") };
        prop_assert_eq!(digest.starts_with('F'), sealed.0);
        let message = his.accept(&from_bob, &alice.keys, pads.1, suite(sealed.1), &once).unwrap();
        let event = takes(&mut hers, &message, &bob, &alice).unwrap();
        let Event::Accepted { digest: named, reply_digest } = event else { panic!("an accept") };
        prop_assert_eq!(&named, &digest);
        prop_assert_eq!(reply_digest.starts_with('F'), sealed.1);
        let both = Some(State::Both { digest, reply_digest });
        prop_assert_eq!(&hers.records.state(&alice.keys.vid, &bob.keys.vid).unwrap(), &both);
        prop_assert_eq!(&his.records.state(&bob.keys.vid, &alice.keys.vid).unwrap(), &both);

        let message = his.seal(&from_bob, &alice.keys, &body, pads.0, suite(sealed.0), &once).unwrap();
        let Event::Application(read) = takes(&mut hers, &message, &bob, &alice).unwrap() else {
            panic!("an application message")
        };
        prop_assert_eq!(&read[..], &body[..]);

        // Either side ends it, and the other is left with nothing.
        let message = hers.decline(&from_alice, &bob.keys, pads.1, suite(sealed.1), &once).unwrap();
        let ended = takes(&mut his, &message, &alice, &bob).unwrap();
        let answered = matches!(ended, Event::Ended { answer: Some(_) });
        prop_assert!(answered);
        prop_assert_eq!(his.records.clone(), Memory::default());
        prop_assert_eq!(hers.records.clone(), Memory::default());
    }

    /// One bit changed anywhere in a relationship message, and the table is what it was.
    #[test]
    fn a_relationship_message_with_one_bit_changed_changes_no_table(
        kind in 0u8..4,
        sealed in any::<bool>(),
        at in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let suite = if sealed { Suite::SealedBox } else { Suite::Hpke };
        let (alice, bob, mut table, mut message) = relationship_sample(kind, suite);
        let before = table.records.clone();
        let at = at.index(message.len());
        message[at] ^= 1 << bit;
        prop_assert!(takes(&mut table, &message, &alice, &bob).is_err(), "byte {} bit {}", at, bit);
        prop_assert_eq!(&table.records, &before);
        // Whole again, it is taken.
        message[at] ^= 1 << bit;
        prop_assert!(takes(&mut table, &message, &alice, &bob).is_ok());
        prop_assert_eq!(table.records != before, kind < 3);
    }

    /// Any fields after the type and the sender of a relationship payload, sealed and signed
    /// by the right keys, are read or refused without a panic; and nothing a table takes of
    /// them has a digest that was not verified.
    #[test]
    fn any_fields_of_a_relationship_payload_are_read_or_refused(
        tag in prop::sample::select(vec!["XRFI", "XRFA", "XRFD", "XPAD"]),
        quads in proptest::collection::vec("[A-Za-z0-9_-]{4}", 0..40),
        starts in prop::sample::select(vec!["", "-JAA", "-JAB", "4BAA", "0A", "I", "F", "-J-A"]),
    ) {
        let (alice, bob) = (party(1), party(2));
        let head = head(alice.keys.vid.as_str(), bob.keys.vid.as_str());
        let field = bytes(alice.keys.vid.as_str().as_bytes());
        let fields = format!("{starts}{}", quads.concat());
        let fields = &fields[..fields.len() / 4 * 4];
        let payload = common::group('Z', &format!("{tag}{field}{fields}"));
        let text = signed(&format!("{head}{}", hpke(&head, &payload, &bob)), &alice.signer);
        let message = Message::parse_text(&text).unwrap();
        let opened = message.open(&alice.keys, Some(&bob.receiver())).unwrap();
        let _ = (opened.invite(), opened.accept(), opened.decline(), opened.padding());
        prop_assert!(opened.application().is_err());

        let mut table = Table::<Memory>::default();
        match table.receive(&message, &alice.keys, &bob.receiver()) {
            Ok(Event::Padding) => prop_assert_eq!(tag, "XPAD"),
            // An invite whose digest holds: these fields would have to hash to themselves.
            Ok(event) => prop_assert!(false, "taken: {:?}", event),
            Err(_) => prop_assert_eq!(&table.records, &Memory::default()),
        }
    }

    #[test]
    fn what_is_made_opens_to_the_same_bytes(
        body in proptest::collection::vec(any::<u8>(), 0..1500),
        pad in 0usize..700,
        how in 0u8..3,
        once in any::<[u8; 32]>(),
        count in 1usize..5,
        need in 1u64..5,
        picks in proptest::collection::vec(any::<bool>(), 4),
    ) {
        let need = need.min(count as u64);
        let (keys, all) = group(count, need);
        // The keys that sign: those picked, and then the first ones until there are enough.
        let mut chosen: Vec<u32> = (0..count as u32).filter(|&i| picks[i as usize]).collect();
        for i in 0..count as u32 {
            if (chosen.len() as u64) < need && !chosen.contains(&i) {
                chosen.push(i);
            }
        }
        let signers: Vec<(u32, &Signer)> = chosen.iter().map(|&i| (i, &all[i as usize])).collect();
        let bob = party(2);
        let sender = Sender { keys: &keys, signers: &signers };
        let message = make(&sender, &bob, &body, pad, how, &once);
        prop_assert_eq!(message.len() % 3, 0);

        let parsed = Message::parse(&message).unwrap();
        prop_assert_eq!(parsed.sender(), &keys.vid);
        prop_assert_eq!(parsed.receiver(), Some(&bob.keys.vid));
        let payload = parsed.open(&keys, Some(&bob.receiver())).unwrap();
        chosen.sort_unstable();
        prop_assert_eq!(&payload.signed_by, &chosen);
        prop_assert_eq!(payload.suite.is_some(), how < 2);
        let read = payload.application().unwrap();
        prop_assert_eq!(&read[..], &body[..]);
        // The text form is the same message.
        let text = openkeri::cesr::to_text(&message).unwrap();
        let again = Message::parse_text(&text).unwrap().open(&keys, Some(&bob.receiver())).unwrap();
        prop_assert_eq!(&again.application().unwrap()[..], &body[..]);

        // With one signature fewer than the threshold asks, the same keys do not make it.
        if need > 1 {
            let few: Vec<(u32, &Signer)> = signers.iter().take(need as usize - 1).cloned().collect();
            let sender = Sender { keys: &keys, signers: &few };
            prop_assert!(sign(&sender, None, &body, 0).is_err());
        }
    }

    /// The padding hides the size of the body: the message grows with the two together.
    #[test]
    fn padding_and_body_together_give_the_size(body in 0usize..400, how in 0u8..3) {
        let (alice, bob) = (party(1), party(2));
        let signers = [(0, &alice.signer)];
        let sender = sender(&alice, &signers);
        let size = |body: usize, pad: usize| make(&sender, &bob, &vec![7; body], pad, how, &[9; 32]).len();
        // Each field is whole groups of three bytes, so sizes are compared at multiples of three.
        let body = body / 3 * 3;
        prop_assert_eq!(size(body, 300), size(body + 300, 0));
        prop_assert_eq!(size(0, body + 300), size(body, 300));
    }

    #[test]
    fn a_message_with_one_bit_changed_is_refused(how in 0u8..3, at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let (alice, bob, mut message) = sample(how);
        prop_assert!(opens(&message, &alice, &bob));
        let at = at.index(message.len());
        message[at] ^= 1 << bit;
        prop_assert!(!opens(&message, &alice, &bob), "byte {} bit {}", at, bit);
    }

    #[test]
    fn a_message_cut_short_or_with_more_after_it_is_refused(
        how in 0u8..3,
        at in any::<prop::sample::Index>(),
        more in proptest::collection::vec(any::<u8>(), 1..40),
    ) {
        let (alice, bob, message) = sample(how);
        let cut = &message[..at.index(message.len())];
        prop_assert!(!opens(cut, &alice, &bob));
        let longer = [&message[..], &more].concat();
        prop_assert!(!opens(&longer, &alice, &bob));
        // And a part of it moved: the two halves the other way round.
        let (front, back) = message.split_at(at.index(message.len()) / 3 * 3);
        if !front.is_empty() && !back.is_empty() {
            prop_assert!(!opens(&[back, front].concat(), &alice, &bob));
        }
    }

    #[test]
    fn any_bytes_are_read_or_refused_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let (alice, bob) = (party(1), party(2));
        prop_assert!(!opens(&bytes, &alice, &bob));
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let _ = Message::parse_text(text);
            let _ = peer::resolve(text);
            let _ = Vid::new(text);
        }
    }

    /// Bytes that start as a message does and then run on: the frame, the version and a sender.
    #[test]
    fn any_bytes_after_a_good_start_are_refused(
        keep in 0usize..120,
        rest in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let (alice, bob, message) = sample(0);
        let keep = keep.min(message.len() - 1);
        let bytes = [&message[..keep], &rest].concat();
        if bytes != message {
            prop_assert!(!opens(&bytes, &alice, &bob));
        }
    }

    #[test]
    fn an_identifier_made_by_the_grammar_is_read_and_one_with_a_stray_character_is_not(
        method in "[a-z0-9]{1,8}",
        parts in proptest::collection::vec("[A-Za-z0-9._-]{1,12}", 1..4),
        stray in "[ #?\\[\\]{}|<>\"^`\\\\]",
        at in any::<prop::sample::Index>(),
    ) {
        let did = format!("did:{method}:{}", parts.join(":"));
        prop_assert_eq!(Vid::new(&did).unwrap().to_string(), did.clone());
        let urn = format!("urn:{}:{}", if method.len() < 2 { "ab" } else { &method }, parts.join(":"));
        prop_assert!(Vid::new(&urn).is_ok(), "{}", urn);
        // A character no identifier holds, anywhere after the scheme.
        for good in [did, urn] {
            let at = 4 + at.index(good.len() - 3);
            let bad = format!("{}{stray}{}", &good[..at], &good[at..]);
            prop_assert!(Vid::new(&bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn a_did_peer_reads_back_and_one_changed_character_is_refused(
        seed in any::<[u8; 32]>(),
        endpoint in "[ -~]{0,60}",
        at in any::<prop::sample::Index>(),
        other in "[1-9A-HJ-NP-Za-km-z]",
    ) {
        let signer = Signer::from_seed(&seed, true);
        let encryption = openkeri::cipher::public_from_signing_key(&signer.public_key()).unwrap();
        let long = peer::long_form(&signer.public_key(), &encryption, &endpoint).unwrap();
        let keys = peer::resolve(&long).unwrap();
        prop_assert_eq!(&keys.signing, &vec![signer.public_key()]);
        prop_assert_eq!(keys.encryption, Some(encryption));
        prop_assert_eq!(peer::short_form(&long).unwrap(), keys.vid);

        let at = 10 + at.index(long.len() - 10);
        if long[at..=at] != other {
            let changed = format!("{}{other}{}", &long[..at], &long[at + 1..]);
            prop_assert!(peer::resolve(&changed).is_err(), "{}", at);
        }
    }
}

/// Alice and Bob with a relationship that stands in both directions in Bob's table, by
/// which Bob takes a nested or a routed message from her.
fn neighbours() -> (Party, Party, Table<Memory>) {
    let (alice, bob) = (party(1), party(2));
    let mut table = Table::<Memory>::default();
    let signers = [(0, &alice.signer)];
    let (message, digest) = invite(
        &sender(&alice, &signers),
        &bob.keys,
        &[3; 16],
        0,
        Suite::Hpke,
        &[9; 32],
    )
    .unwrap();
    takes(&mut table, &message, &alice, &bob).unwrap();
    let signers = [(0, &bob.signer)];
    table
        .accept(
            &sender(&bob, &signers),
            &alice.keys,
            0,
            Suite::Hpke,
            &[8; 32],
        )
        .unwrap();
    assert!(matches!(
        table.records.state(&bob.keys.vid, &alice.keys.vid).unwrap(),
        Some(State::Both { digest: held, .. }) if held == digest
    ));
    (alice, bob, table)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// A nested or a routed message opens to the hops and the inner message it was made
    /// with, whatever the hops, the padding and the two ciphers, and the padding is all
    /// that its size depends on beside them.
    #[test]
    fn a_nested_or_routed_message_opens_to_its_hops_and_its_inner_message(
        hops in proptest::collection::vec("did:example:[a-z0-9]{1,40}", 0..=MAX_HOPS),
        body in proptest::collection::vec(any::<u8>(), 0..200),
        pad in 0usize..300,
        inner_how in 0u8..3,
        sealed_box in any::<bool>(),
        once in any::<[u8; 32]>(),
    ) {
        let (alice, bob, carol) = (party(1), party(2), party(3));
        let signers = [(0, &carol.signer)];
        let inner = make(&sender(&carol, &signers), &bob, &body, 0, inner_how, &[7; 32]);
        let hops: Vec<Vid> = hops.iter().map(|hop| Vid::new(hop).unwrap()).collect();
        let suite = if sealed_box { Suite::SealedBox } else { Suite::Hpke };
        let signers = [(0, &alice.signer)];
        let from = sender(&alice, &signers);
        let message = if hops.is_empty() {
            prop_assert!(route(&from, &bob.keys, &hops, &inner, pad, suite, &once).is_err());
            nest(&from, &bob.keys, &inner, pad, suite, &once)
        } else {
            route(&from, &bob.keys, &hops, &inner, pad, suite, &once)
        }
        .unwrap();
        let opened = Message::parse(&message)
            .unwrap()
            .open(&alice.keys, Some(&bob.receiver()))
            .unwrap();
        prop_assert_eq!(opened.kind, Kind::Hop);
        let read = opened.hop().unwrap();
        prop_assert_eq!(&read.hops, &hops);
        prop_assert_eq!(&read.bytes, &inner);
        prop_assert!(opened.application().is_err() && opened.invite().is_err());
        // The inner message is whole, and opens as it would alone.
        let payload = read.open(&carol.keys, Some(&bob.receiver())).unwrap();
        prop_assert_eq!(&payload.application().unwrap()[..], &body[..]);

        // A table gives the same: the inner message of a nested one, and of a routed one the
        // next hop and the hops after it. Neither changes the table.
        let (_, _, mut table) = neighbours();
        let before = table.records.clone();
        match takes(&mut table, &message, &alice, &bob).unwrap() {
            Event::Nested(nested) => {
                prop_assert!(hops.is_empty());
                prop_assert_eq!(nested.bytes(), &inner[..]);
            }
            Event::Forward(forward) => {
                prop_assert_eq!(Some(&forward.next), hops.first());
                prop_assert_eq!(&forward.hops[..], &hops[1..]);
                prop_assert_eq!(&forward.bytes, &inner);
            }
            other => prop_assert!(false, "{:?}", other),
        }
        prop_assert_eq!(&table.records, &before);
    }

    /// One bit changed anywhere in a nested message, outside or inside, and nothing of it
    /// is taken: no table changes. Whole again, it is taken.
    #[test]
    fn a_nested_message_with_one_bit_changed_changes_no_table(
        invites in any::<bool>(),
        inside in any::<bool>(),
        at in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let (alice, bob, mut table) = neighbours();
        let new = party(3);
        let signers = [(0, &new.signer)];
        let from_new = sender(&new, &signers);
        // The inner message: the invite of a nested relationship, or a message to Bob from
        // a sender he has no relationship with, which is refused whole and changed.
        let mut inner = if invites {
            invite_nested(&from_new, &[4; 16], 0, Suite::Hpke).unwrap().0
        } else {
            sign(&from_new, Some(&bob.keys.vid), b"from a stranger", 0).unwrap()
        };
        let signers = [(0, &alice.signer)];
        let from = sender(&alice, &signers);
        let wrap = |inner: &[u8]| {
            // The inner message is put in as it is, whole or not.
            let text = openkeri::cesr::to_text(inner).unwrap();
            let head = head(alice.keys.vid.as_str(), bob.keys.vid.as_str());
            let field = bytes(alice.keys.vid.as_str().as_bytes());
            let payload = common::group('Z', &format!("XHOP{field}-JAA4BAA{text}"));
            let whole = signed(&format!("{head}{}", hpke(&head, &payload, &bob)), &alice.signer);
            openkeri::cesr::to_binary(&whole).unwrap()
        };
        let before = table.records.clone();
        let local = if invites { None } else { Some(bob.receiver()) };
        let whole = |table: &mut Table<Memory>, message: &[u8]| -> openkeri_tsp::Result<Event> {
            match takes(table, message, &alice, &bob)? {
                Event::Nested(nested) => table.receive_nested(&nested, &new.keys, local.as_ref()),
                other => Ok(other),
            }
        };
        if inside {
            let at = at.index(inner.len());
            inner[at] ^= 1 << bit;
            prop_assert!(whole(&mut table, &wrap(&inner)).is_err(), "byte {} bit {}", at, bit);
            inner[at] ^= 1 << bit;
        } else {
            let mut message = nest(&from, &bob.keys, &inner, 0, Suite::Hpke, &[5; 32]).unwrap();
            let at = at.index(message.len());
            message[at] ^= 1 << bit;
            prop_assert!(whole(&mut table, &message).is_err(), "byte {} bit {}", at, bit);
        }
        prop_assert_eq!(&table.records, &before);
        let taken = whole(&mut table, &wrap(&inner));
        prop_assert_eq!(taken.is_ok(), invites);
        prop_assert_eq!(table.records != before, invites);
    }

    /// Any fields after the type and the sender of a nested or routed payload, sealed and
    /// signed by a neighbour, are read or refused without a panic, and change no table.
    #[test]
    fn any_fields_of_a_nested_or_routed_payload_are_read_or_refused(
        quads in proptest::collection::vec("[A-Za-z0-9_-]{4}", 0..60),
        starts in prop::sample::select(vec![
            "", "-JAA", "-JAA4BAA", "-JAA4BAA-EAA", "-JAB", "-JAC4BAA", "-JAA4BAA-EAB", "4BAA", "-J-A",
        ]),
    ) {
        let (alice, bob, mut table) = neighbours();
        let before = table.records.clone();
        let head = head(alice.keys.vid.as_str(), bob.keys.vid.as_str());
        let field = bytes(alice.keys.vid.as_str().as_bytes());
        let fields = format!("{starts}{}", quads.concat());
        let payload = common::group('Z', &format!("XHOP{field}{fields}"));
        let text = signed(&format!("{head}{}", hpke(&head, &payload, &bob)), &alice.signer);
        let message = Message::parse_text(&text).unwrap();
        let opened = message.open(&alice.keys, Some(&bob.receiver())).unwrap();
        let read = opened.hop();
        match table.receive(&message, &alice.keys, &bob.receiver()) {
            Ok(Event::Nested(nested)) => {
                let read = read.unwrap();
                prop_assert!(read.hops.is_empty());
                prop_assert_eq!(nested.bytes(), &read.bytes[..]);
                // What is inside is a message or is refused, with or without an identifier
                // of ours to take it.
                let _ = nested.message();
                for local in [None, Some(bob.receiver())] {
                    let event = table.receive_nested(&nested, &alice.keys, local.as_ref());
                    prop_assert!(event.is_err(), "taken: {:?}", event);
                }
            }
            Ok(Event::Forward(forward)) => {
                let read = read.unwrap();
                prop_assert_eq!(Some(&forward.next), read.hops.first());
                prop_assert!(forward.hops.len() < MAX_HOPS);
            }
            Ok(event) => prop_assert!(false, "taken: {:?}", event),
            Err(_) => prop_assert!(read.is_err()),
        }
        prop_assert_eq!(&table.records, &before);
    }

    /// A routed message arrives whole through any number of intermediaries: each takes one
    /// hop off, none changes its table, and the destination gets the inner message as a
    /// nested one from the last.
    #[test]
    fn a_routed_message_arrives_whole_through_any_number_of_intermediaries(
        count in 1usize..=6,
        body in proptest::collection::vec(any::<u8>(), 0..100),
        pad in 0usize..40,
    ) {
        // The source, the intermediaries in order, and the destination: each is the
        // neighbour of the next, under one identifier each.
        let parties: Vec<Party> = (0..count + 2).map(|n| party(10 + n as u8)).collect();
        let mut tables: Vec<Table<Memory>> = (0..count + 2).map(|_| Table::default()).collect();
        for n in 0..count + 1 {
            let (a, b) = (&parties[n], &parties[n + 1]);
            let signers = [(0, &a.signer)];
            let message = tables[n]
                .invite(&sender(a, &signers), &b.keys, &[1; 16], 0, Suite::Hpke, &[1; 32])
                .unwrap();
            takes(&mut tables[n + 1], &message, a, b).unwrap();
            let signers = [(0, &b.signer)];
            let message = tables[n + 1]
                .accept(&sender(b, &signers), &a.keys, 0, Suite::Hpke, &[2; 32])
                .unwrap();
            takes(&mut tables[n], &message, b, a).unwrap();
        }
        let before = tables.clone();

        // The end-to-end message is between two other identifiers.
        let (from, to) = (party(1), party(2));
        let signers = [(0, &from.signer)];
        let inner = seal(&sender(&from, &signers), &to.keys, &body, 0, Suite::Hpke, &[3; 32]).unwrap();
        let hops: Vec<Vid> = parties[2..].iter().map(|p| p.keys.vid.clone()).collect();
        let signers = [(0, &parties[0].signer)];
        let mut message = route(
            &sender(&parties[0], &signers),
            &parties[1].keys,
            &hops,
            &inner,
            pad,
            Suite::Hpke,
            &[4; 32],
        )
        .unwrap();
        for n in 1..=count {
            let event = takes(&mut tables[n], &message, &parties[n - 1], &parties[n]).unwrap();
            let Event::Forward(forward) = event else {
                panic!("a routed message");
            };
            prop_assert_eq!(&forward.next, &parties[n + 1].keys.vid);
            prop_assert_eq!(forward.hops.len(), count - n);
            prop_assert_eq!(&forward.bytes, &inner);
            let signers = [(0, &parties[n].signer)];
            message = tables[n]
                .forward(
                    &forward,
                    &sender(&parties[n], &signers),
                    &parties[n + 1].keys,
                    pad,
                    Suite::Hpke,
                    &[5; 32],
                )
                .unwrap();
        }
        let last = count + 1;
        let event = takes(&mut tables[last], &message, &parties[count], &parties[last]).unwrap();
        let Event::Nested(nested) = event else {
            panic!("a nested message");
        };
        prop_assert_eq!(nested.bytes(), &inner[..]);
        let payload = nested.message().unwrap().open(&from.keys, Some(&to.receiver())).unwrap();
        prop_assert_eq!(&payload.application().unwrap()[..], &body[..]);
        for (table, before) in tables.iter().zip(&before) {
            prop_assert_eq!(&table.records, &before.records);
        }
    }
}
