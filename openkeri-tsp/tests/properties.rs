//! Properties over generated messages: what is made opens to what went in, and a message
//! changed in any way is refused.

mod common;

use common::*;
use openkeri::keys::Signer;
use openkeri::threshold::Threshold;
use openkeri_tsp::{peer, seal, sign, Keys, Message, Sender, Suite, Vid};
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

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
