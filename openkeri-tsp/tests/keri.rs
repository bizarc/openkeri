//! A KERI identifier as sender and as receiver: several keys under a threshold, the keys of
//! the state its log has reached, and what a rotation changes.

mod common;

use common::*;
use openkeri::cesr;
use openkeri::cipher;
use openkeri::event::{incept, rotate, Event, Inception, Message as Signed, Rotation};
use openkeri::kel::{KeyState, Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::threshold::Threshold;
use openkeri_tsp::{keri, seal, sign, Keys, Message, Receiver, Sender, Suite, Vid};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn weighted() -> Threshold {
    Threshold::from_json(&serde_json::json!(["1/2", "1/2", "1/2"])).unwrap()
}

fn accept(log: &mut Log, event: &Event, by: &[&Signer]) {
    let signatures = by
        .iter()
        .enumerate()
        .map(|(i, key)| key.sign_indexed(&event.raw, i as u32))
        .collect();
    let message = Signed::new(event.clone(), signatures);
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
}

fn state(log: &Log, pre: &str) -> KeyState {
    log.kel(pre).unwrap().state().unwrap().clone()
}

/// An identifier with three keys, any two of which sign, and the three it will rotate to.
struct Group {
    log: Log,
    pre: String,
    said: String,
    now: [Signer; 3],
    next: [Signer; 3],
}

fn group_of_three() -> Group {
    let now = [signer(11), signer(12), signer(13)];
    let next = [signer(21), signer(22), signer(23)];
    let mut terms = Inception::single(&now[0].public_key(), &key_digest(&next[0].public_key()));
    for (key, after) in now.iter().zip(&next).skip(1) {
        terms.keys.push(key.public_key());
        terms.next.push(key_digest(&after.public_key()));
    }
    terms.threshold = weighted();
    terms.next_threshold = weighted();
    terms.self_addressing = true;
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    accept(&mut log, &icp, &[&now[0], &now[1], &now[2]]);
    Group {
        log,
        pre: icp.pre().to_string(),
        said: icp.said().to_string(),
        now,
        next,
    }
}

fn private_of(n: u8) -> String {
    let seed = cesr::encode("A", &[n; 32]).unwrap();
    cipher::private_from_seed(&seed).unwrap().to_string()
}

#[test]
fn a_keri_identifier_is_written_as_a_urn_or_a_did_webs() {
    let g = group_of_three();
    let urn = keri::vid(&g.pre).unwrap();
    assert_eq!(urn.as_str(), format!("urn:keri:{}", g.pre));
    assert_eq!(keri::aid_of(&urn).unwrap(), g.pre);
    let webs = Vid::new(&format!("did:webs:example.com%3A8080:dws:{}", g.pre)).unwrap();
    assert_eq!(keri::aid_of(&webs).unwrap(), g.pre);

    let state = state(&g.log, &g.pre);
    for vid in [&urn, &webs] {
        let keys = keri::keys(vid, &state).unwrap();
        assert_eq!(&keys.vid, vid);
        assert_eq!(keys.signing, state.keys);
        assert_eq!(keys.threshold, weighted());
        // The encryption key is the X25519 form of the first signing key.
        let first = cipher::public_from_signing_key(&g.now[0].public_key()).unwrap();
        assert_eq!(keys.encryption, Some(first));
    }

    for bad in ["urn:keri:", "urn:keri:nope", "urn:keri:EKYGGh"] {
        assert!(
            Vid::new(bad).is_err() || keri::aid_of(&Vid::new(bad).unwrap()).is_err(),
            "{bad}"
        );
    }
    assert!(keri::vid("nope").is_err());
    for other in [
        "did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq",
        "urn:said:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP",
        "did:web:example.com",
    ] {
        let refused = keri::aid_of(&Vid::new(other).unwrap()).unwrap_err().0;
        assert!(refused.contains("is not a KERI identifier"), "{refused}");
    }
    let bare = Vid::new(&format!("did:webs:{}", g.pre)).unwrap();
    assert!(keri::aid_of(&bare)
        .unwrap_err()
        .0
        .contains("a host and a KERI prefix"));

    // The keys of one identifier are not another's.
    let stranger = keri::vid("EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP").unwrap();
    let refused = keri::keys(&stranger, &state).unwrap_err().0;
    assert!(
        refused.contains("is not the identifier of this key state"),
        "{refused}"
    );
}

#[test]
fn any_two_of_three_keys_send_and_the_signatures_name_their_keys() {
    let g = group_of_three();
    let bob = party(2);
    let vid = keri::vid(&g.pre).unwrap();
    let keys = keri::keys(&vid, &state(&g.log, &g.pre)).unwrap();

    for (suite, pair) in [
        (Suite::Hpke, [0usize, 1]),
        (Suite::Hpke, [2, 0]),
        (Suite::SealedBox, [1, 2]),
    ] {
        let signers: Vec<(u32, &Signer)> = pair.iter().map(|&i| (i as u32, &g.now[i])).collect();
        let sender = Sender {
            keys: &keys,
            signers: &signers,
        };
        let message = seal(&sender, &bob.keys, b"from the group", 5, suite, &[3; 32]).unwrap();
        let message = Message::parse(&message).unwrap();
        assert_eq!(message.sender(), &vid);
        let payload = message.open(&keys, Some(&bob.receiver())).unwrap();
        let mut expected: Vec<u32> = pair.iter().map(|&i| i as u32).collect();
        expected.sort_unstable();
        assert_eq!(
            payload.signed_by, expected,
            "the signatures are in the order of the keys"
        );
        assert_eq!(payload.suite, Some(suite));
        assert_eq!(&payload.application().unwrap()[..], b"from the group");
    }

    // All three sign, and a signed-only message works the same way.
    let all: Vec<(u32, &Signer)> = g
        .now
        .iter()
        .enumerate()
        .map(|(i, k)| (i as u32, k))
        .collect();
    let sender = Sender {
        keys: &keys,
        signers: &all,
    };
    let message = sign(&sender, None, b"to anyone", 0).unwrap();
    let payload = Message::parse(&message).unwrap().open(&keys, None).unwrap();
    assert_eq!(payload.signed_by, [0, 1, 2]);
    assert_eq!(&payload.application().unwrap()[..], b"to anyone");
}

#[test]
fn signers_that_cannot_make_an_acceptable_message_are_refused_before_one_is_made() {
    let g = group_of_three();
    let bob = party(2);
    let keys = keri::keys(&keri::vid(&g.pre).unwrap(), &state(&g.log, &g.pre)).unwrap();
    let attempt = |signers: &[(u32, &Signer)]| {
        let sender = Sender {
            keys: &keys,
            signers,
        };
        let sealed = seal(&sender, &bob.keys, b"x", 0, Suite::Hpke, &[3; 32]);
        let clear = sign(&sender, None, b"x", 0);
        assert_eq!(sealed.is_err(), clear.is_err());
        sealed.err().map(|e| e.0).unwrap_or_default()
    };
    assert_eq!(attempt(&[(0, &g.now[0]), (1, &g.now[1])]), "");
    assert!(attempt(&[]).contains("do not meet the threshold"));
    assert!(attempt(&[(0, &g.now[0])]).contains("do not meet the threshold"));
    assert!(
        attempt(&[(0, &g.now[0]), (0, &g.now[0])]).contains("two signers are given for one index")
    );
    assert!(attempt(&[(0, &g.now[0]), (3, &g.now[1])]).contains("has no signing key 3"));
    assert!(attempt(&[(0, &g.now[1]), (1, &g.now[0])]).contains("is not the key"));
    assert!(attempt(&[(0, &g.now[0]), (1, &g.next[1])]).contains("the signer at 1 is not the key"));

    // The receiver is one this stage can seal to.
    let signers = [(0, &g.now[0]), (1, &g.now[1])];
    let sender = Sender {
        keys: &keys,
        signers: &signers,
    };
    let mut keyless = bob.keys.clone();
    keyless.encryption = None;
    let refused = seal(&sender, &keyless, b"x", 0, Suite::Hpke, &[3; 32])
        .unwrap_err()
        .0;
    assert!(refused.contains("has no encryption key"), "{refused}");
    let mut odd = bob.keys.clone();
    odd.signing.clear();
    assert!(seal(&sender, &odd, b"x", 0, Suite::Hpke, &[3; 32]).is_err());

    // The text gives an Ed25519 signature one character for its index: 64 keys at most sign.
    let many: Vec<Signer> = (0..65).map(|n| signer(100 + n)).collect();
    let wide = Keys {
        vid: Vid::new("urn:test:wide").unwrap(),
        signing: many.iter().map(Signer::public_key).collect(),
        threshold: Threshold::Simple(1),
        encryption: None,
    };
    for (index, fits) in [(63u32, true), (64, false)] {
        let signers = [(index, &many[index as usize])];
        let sender = Sender {
            keys: &wide,
            signers: &signers,
        };
        match sign(&sender, None, b"x", 0) {
            Ok(message) => {
                assert!(fits);
                let payload = Message::parse(&message).unwrap().open(&wide, None).unwrap();
                assert_eq!(payload.signed_by, [63]);
            }
            Err(e) => {
                assert!(!fits);
                assert!(
                    e.0.contains("the index 64 does not fit the code 'B'"),
                    "{}",
                    e.0
                );
            }
        }
    }
}

/// A message with fewer signatures than the threshold asks, made by a sender whose own copy of
/// its keys asks for less.
#[test]
fn a_receiver_holds_the_signatures_to_the_threshold_of_the_log() {
    let g = group_of_three();
    let bob = party(2);
    let keys = keri::keys(&keri::vid(&g.pre).unwrap(), &state(&g.log, &g.pre)).unwrap();
    let mut lax = keys.clone();
    lax.threshold = Threshold::Simple(1);

    let one = [(2, &g.now[2])];
    let sender = Sender {
        keys: &lax,
        signers: &one,
    };
    let message = seal(
        &sender,
        &bob.keys,
        b"one of three",
        0,
        Suite::Hpke,
        &[3; 32],
    )
    .unwrap();
    let message = Message::parse(&message).unwrap();
    let refused = message.open(&keys, Some(&bob.receiver())).err().unwrap().0;
    assert!(refused.contains("do not meet the threshold"), "{refused}");
    assert!(message.open(&lax, Some(&bob.receiver())).is_ok());

    // Two signatures, one of them by a key that is not the identifier's at that index: refused,
    // though the other alone would not have been asked for more under a threshold of one.
    let mut forged = lax.clone();
    forged.signing[1] = signer(99).public_key();
    let stranger = signer(99);
    let two = [(1, &stranger), (2, &g.now[2])];
    let sender = Sender {
        keys: &forged,
        signers: &two,
    };
    let message = sign(&sender, None, b"x", 0).unwrap();
    let message = Message::parse(&message).unwrap();
    let refused = message.open(&lax, None).err().unwrap().0;
    assert!(
        refused.contains("the signature of key 1 does not verify"),
        "{refused}"
    );
}

#[test]
fn a_group_receives_at_the_key_made_from_its_first_signing_key() {
    let g = group_of_three();
    let alice = party(1);
    let keys = keri::keys(&keri::vid(&g.pre).unwrap(), &state(&g.log, &g.pre)).unwrap();
    let signers = [(0, &alice.signer)];
    for suite in [Suite::Hpke, Suite::SealedBox] {
        let message = seal(
            &sender(&alice, &signers),
            &keys,
            b"to the group",
            0,
            suite,
            &[4; 32],
        );
        let message = Message::parse(&message.unwrap()).unwrap();
        let first = private_of(11);
        let to = Receiver {
            keys: &keys,
            private: &first,
        };
        let payload = message.open(&alice.keys, Some(&to)).unwrap();
        assert_eq!(&payload.application().unwrap()[..], b"to the group");
        // The second key's holder cannot open it.
        let second = private_of(12);
        let to = Receiver {
            keys: &keys,
            private: &second,
        };
        assert!(message.open(&alice.keys, Some(&to)).is_err());
    }
}

#[test]
fn a_rotation_changes_the_keys_that_sign_and_the_key_that_opens() {
    let mut g = group_of_three();
    let bob = party(2);
    let vid = keri::vid(&g.pre).unwrap();
    let before = keri::keys(&vid, &state(&g.log, &g.pre)).unwrap();

    let old = [(0, &g.now[0]), (1, &g.now[1])];
    let sender = Sender {
        keys: &before,
        signers: &old,
    };
    let sent_before = seal(&sender, &bob.keys, b"before", 0, Suite::Hpke, &[5; 32]).unwrap();
    let signers = [(0, &bob.signer)];
    let to_before = seal(
        &common::sender(&bob, &signers),
        &before,
        b"to the old key",
        0,
        Suite::Hpke,
        &[6; 32],
    )
    .unwrap();

    let after_next = [signer(31), signer(32), signer(33)];
    let rot = rotate(&Rotation {
        pre: g.pre.clone(),
        sn: 1,
        prior: g.said.clone(),
        keys: g.next.iter().map(Signer::public_key).collect(),
        threshold: weighted(),
        next: after_next
            .iter()
            .map(|k| key_digest(&k.public_key()))
            .collect(),
        next_threshold: weighted(),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let next: Vec<&Signer> = g.next.iter().collect();
    accept(&mut g.log, &rot, &next);
    let after = keri::keys(&vid, &state(&g.log, &g.pre)).unwrap();
    assert_ne!(after.signing, before.signing);
    assert_ne!(after.encryption, before.encryption);

    // What the old keys signed does not verify under the new state, and does under the old.
    let message = Message::parse(&sent_before).unwrap();
    let refused = message.open(&after, Some(&bob.receiver())).err().unwrap().0;
    assert!(refused.contains("does not verify"), "{refused}");
    assert!(message.open(&before, Some(&bob.receiver())).is_ok());
    // The new keys sign.
    let new = [(1, &g.next[1]), (2, &g.next[2])];
    let sender = Sender {
        keys: &after,
        signers: &new,
    };
    let message = seal(&sender, &bob.keys, b"after", 0, Suite::Hpke, &[5; 32]).unwrap();
    let payload = Message::parse(&message)
        .unwrap()
        .open(&after, Some(&bob.receiver()))
        .unwrap();
    assert_eq!(&payload.application().unwrap()[..], b"after");
    // The old keys no longer make a message as the identifier.
    let sender = Sender {
        keys: &after,
        signers: &old,
    };
    assert!(seal(&sender, &bob.keys, b"x", 0, Suite::Hpke, &[5; 32]).is_err());

    // What was sealed to the old first key opens with its private half and not the new one's.
    let message = Message::parse(&to_before).unwrap();
    let (old_private, new_private) = (private_of(11), private_of(21));
    let with = |keys, private| message.open(&bob.keys, Some(&Receiver { keys, private }));
    assert!(with(&before, &old_private).is_ok());
    assert!(with(&after, &new_private).is_err());
}

#[test]
fn an_identifier_with_no_usable_keys_is_refused() {
    let g = group_of_three();
    let vid = keri::vid(&g.pre).unwrap();
    let mut state = state(&g.log, &g.pre);
    state.keys.clear();
    state.threshold = Threshold::Simple(0);
    assert!(keri::keys(&vid, &state)
        .unwrap_err()
        .0
        .contains("has no signing key"));

    // A key that is not Ed25519: here a secp256k1 key, by its code.
    let mut state = self::state(&g.log, &g.pre);
    state.keys[2] = cesr::encode("1AAB", &[2; 33]).unwrap();
    assert!(keri::keys(&vid, &state)
        .unwrap_err()
        .0
        .contains("not Ed25519"));
    // Bytes under the Ed25519 code that are no point on the curve have no X25519 form.
    let mut state = self::state(&g.log, &g.pre);
    let mut off = [0u8; 32];
    off[0] = 2;
    state.keys[0] = cesr::encode("D", &off).unwrap();
    assert!(keri::keys(&vid, &state).is_err());
}
