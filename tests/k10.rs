//! Roadmap row K10: key keeping. Keys stretched from a salt as keripy
//! stretches them, the keeper's inception and rotation of an identifier's
//! keys, encryption of every secret at rest, and keys from a passcode.

#![cfg(all(feature = "argon2", feature = "x25519"))]

use std::cell::Cell;
use std::rc::Rc;

use openkeri::event::{incept, rotate, Inception, Message, Rotation};
use openkeri::keep::{self, Algo, Keeper, Sequence, Terms};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, verify, Algorithm, Signer};
use openkeri::salt::{self, Tier};
use openkeri::threshold::Threshold;

/// keripy's test salt: the bytes `0123456789abcdef`.
const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";

fn refused<T>(result: openkeri::Result<T>, words: &str) {
    match result {
        Ok(_) => panic!("accepted; expected a refusal with '{words}'"),
        Err(error) => assert!(error.0.contains(words), "{error}"),
    }
}

/// A source that counts up, so every draw differs and a test repeats.
fn counting() -> keep::Source {
    let next = Rc::new(Cell::new(1u8));
    Box::new(move |bytes: &mut [u8]| {
        let n = next.get();
        next.set(n.wrapping_add(1));
        bytes.fill(n);
        Ok(())
    })
}

fn keeper() -> Keeper {
    Keeper::with_source(Some(SALT), Tier::Test, counting()).unwrap()
}

#[test]
fn keys_stretched_from_a_salt_are_keripys() {
    // keripy tests/core/test_signing.py test_salter: the path "01", at the test cost and at the low tier.
    let quick = Sequence::new(SALT, "", Tier::Test).unwrap();
    assert_eq!(quick.path(0, 1), "01");
    let made = quick.key(0, 1, true).unwrap();
    assert_eq!(
        made.seed.as_str(),
        "AMPsqBZxWdtYpBhrWnKYitwFa77s902Q-nX3sPTzqs0R"
    );
    assert_eq!(
        made.signer.public_key(),
        "DFYFwZJOMNy3FknECL8tUaQZRBUyQ9xCv6F8ckG-UCrC"
    );
    let low = Sequence::new(SALT, "", Tier::Low)
        .unwrap()
        .key(0, 1, true)
        .unwrap();
    assert_eq!(
        low.seed.as_str(),
        "AEkqQiNTexWB9fTLpgJp_lXW63tFlT-Y0_mgQww4o-dC"
    );
    assert_eq!(
        low.signer.public_key(),
        "DPJGyH9H1M_SUSf18RzX8OqdyhxEyZJpKm5Em0PnpsWd"
    );

    // test_gensignerswithsalter: four signers at the paths "0" to "3".
    let raw = b"g\x15\x89\x1a@\xa4\xa47\x07\xb9Q\xb8\x18\xcdJW";
    let seeds: Vec<String> = (0..4u8)
        .map(|i| {
            keep::at_path(raw, &format!("{i:x}"), Tier::Low, Algorithm::Ed25519, true)
                .unwrap()
                .seed
                .to_string()
        })
        .collect();
    assert_eq!(
        seeds,
        [
            "AK8F6AAiYDpXlWdj2O5F5-6wNCCNJh2A4XOlqwR_HwwH",
            "AOs8-zNPPh0EhavdrCfCiTk9nGeO8e6VxUCzwdKXJAd0",
            "AHMBU5PsIJN2U9m7j0SGyvs8YD8fkym2noELzxIrzfdG",
            "AJZ7ZLd7unQ4IkMUwE69NXcvDO9rrmmRH_Xk3TPu9BpP",
        ]
    );
    // A key that cannot rotate has the same seed under the other key code.
    let fixed = quick.key(0, 1, false).unwrap();
    assert_eq!(fixed.seed, made.seed);
    assert!(fixed.signer.public_key().starts_with('B'));
    // Two stems of one salt share no key.
    let other = Sequence::new(SALT, "red", Tier::Test)
        .unwrap()
        .key(0, 1, true)
        .unwrap();
    assert_ne!(other.seed, made.seed);
    refused(
        Sequence::new("0AAwMTIzNDU2Nzg5YWJjZGV", "", Tier::Test).map(|_| ()),
        "",
    );
}

#[test]
fn a_keeper_makes_the_keys_of_an_inception_and_each_rotation_as_keripy_does() {
    // keripy tests/app/test_keeping.py test_manager.
    let mut keeper = keeper();
    assert_eq!((keeper.pidx(), keeper.aeid()), (0, ""));
    assert_eq!(keeper.salt().unwrap().as_str(), SALT);
    let made = keeper.incept(&Terms::default()).unwrap();
    assert_eq!(made.keys, ["DFRtyHAjSuJaRX6TDPva35GN11VHAruaOXMc79ZYDKsT"]);
    assert_eq!(made.next, ["EBhBRqVbqhhP7Ciah5pMIOdsY5Mm1ITm2Fjqb028tylu"]);
    assert_eq!(keeper.pidx(), 1);
    let first = made.keys[0].clone();
    let record = keeper.record(&first).unwrap();
    assert_eq!(
        (record.pidx, record.algo, record.stem.as_str()),
        (0, Algo::Salty, "")
    );
    assert_eq!((record.new.ridx, record.new.kidx), (0, 0));
    assert_eq!(
        record.next.keys,
        ["DHByVjuBrM1D9K71TuE5dq1HVDNS5-aLD-wcIlHiVoXX"]
    );
    assert_eq!((record.next.ridx, record.next.kidx), (1, 1));
    assert!(record.old.keys.is_empty());

    // The record moves to the identifier the inception event gives.
    let pre = "DCu5o5cxzv1lgMqxMVG3IcCNK4lpFfpMM-9rfkY3XVUc";
    keeper.rename(&first, pre).unwrap();
    assert!(keeper.record(&first).is_none());
    refused(keeper.rename(&first, pre), "does not hold");
    let message = b"what is signed";
    let signatures = keeper.sign(pre, message).unwrap();
    assert_eq!(signatures.len(), 1);
    assert!(verify(&first, message, &signatures[0].raw).unwrap());

    let rotated = keeper.rotate(pre, 1).unwrap();
    assert_eq!(
        rotated.keys,
        ["DHByVjuBrM1D9K71TuE5dq1HVDNS5-aLD-wcIlHiVoXX"]
    );
    let record = keeper.record(pre).unwrap();
    assert_eq!(record.old.keys, std::slice::from_ref(&first));
    assert_eq!((record.next.ridx, record.next.kidx), (2, 2));
    let third = Sequence::new(SALT, "0", Tier::Test)
        .unwrap()
        .key(2, 2, true)
        .unwrap();
    assert_eq!(record.next.keys, [third.signer.public_key()]);
    assert_eq!(rotated.next, [key_digest(&third.signer.public_key())]);
    // keripy's test rotates at the low tier: the key at the same place of the sequence.
    let low = Sequence::new(SALT, "0", Tier::Low)
        .unwrap()
        .key(2, 2, true)
        .unwrap();
    assert_eq!(
        low.signer.public_key(),
        "DAoQ1WxT29XtCFtOpJZyuO2q38BD8KTefktf7X0WN4YW"
    );
    assert_eq!(
        key_digest(&low.signer.public_key()),
        "EJczV8HmnEWZiEHw2lVuSatrvzCmJOZ3zpa7JFfrnjau"
    );
    // The keys just retired are kept one rotation; the next rotation erases their seeds.
    keeper.signer(&first).unwrap();
    keeper.rotate(pre, 1).unwrap();
    refused(keeper.signer(&first).map(|_| ()), "holds no seed");
    // The salt gives an erased key back.
    let again = keeper.reproduce(pre, 0, 0, 1).unwrap();
    assert_eq!(again[0].signer.public_key(), first);

    // No next keys: the identifier cannot rotate again.
    keeper.rotate(pre, 0).unwrap();
    assert!(keeper.record(pre).unwrap().next.keys.is_empty());
    refused(keeper.rotate(pre, 1), "cannot rotate");
    refused(
        keeper.rotate("DAoQ1WxT29XtCFtOpJZyuO2q38BD8KTefktf7X0WN4YW", 1),
        "does not hold",
    );

    // A stem takes the place of the sequence's number.
    let stemmed = Terms {
        stem: Some("red"),
        ..Terms::default()
    };
    let red = keeper.incept(&stemmed).unwrap();
    assert_eq!(red.keys, ["DOtu4gX3oc4feusD8wWIykLhjkpiJHXEe29eJ2b_1CyM"]);
    assert_eq!(red.next, ["EIGjhyyBRcqCkPE9bmkph7morew0wW0ak-rQ-dHCH-M2"]);
    assert_eq!(
        keeper.record(&red.keys[0]).unwrap().next.keys,
        ["DBzZ6vejSNAZpXv1SDRnIF_P1UqcW5d2pu2U-v-uhXvE"]
    );
    refused(keeper.incept(&stemmed), "already holds");
    refused(
        keeper.incept(&Terms {
            count: 0,
            ..Terms::default()
        }),
        "at least one",
    );

    // Several keys: the next keys follow the signing keys in the sequence.
    let several = keeper
        .incept(&Terms {
            count: 2,
            next_count: 3,
            stem: Some("blue"),
            ..Terms::default()
        })
        .unwrap();
    assert_eq!((several.keys.len(), several.next.len()), (2, 3));
    let record = keeper.record(&several.keys[0]).unwrap();
    assert_eq!((record.next.ridx, record.next.kidx), (1, 2));
    let blue = Sequence::new(SALT, "blue", Tier::Test).unwrap();
    assert_eq!(
        blue.key(1, 4, true).unwrap().signer.public_key(),
        record.next.keys[2]
    );
    let pre = several.keys[0].clone();
    let rotated = keeper.rotate(&pre, 2).unwrap();
    assert_eq!(rotated.keys.len(), 3);
    let record = keeper.record(&pre).unwrap();
    assert_eq!((record.next.ridx, record.next.kidx), (2, 5));
    assert_eq!(
        keeper
            .sign(&pre, b"x")
            .unwrap()
            .iter()
            .map(|s| s.index)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );

    // A witness's key: one that cannot rotate, with no next key.
    let witness = keeper
        .incept(&Terms {
            next_count: 0,
            stem: Some("wit0"),
            transferable: false,
            ..Terms::default()
        })
        .unwrap();
    assert!(witness.keys[0].starts_with('B') && witness.next.is_empty());
}

#[test]
fn every_secret_is_a_cipher_at_rest() {
    let mut keeper = keeper();
    let made = keeper.incept(&Terms::default()).unwrap();
    let pre = made.keys[0].clone();
    let own = "0ABhYmNkZWZnaGlqa2xtbm9w";
    keeper
        .incept(&Terms {
            salt: Some(own),
            stem: Some("own"),
            ..Terms::default()
        })
        .unwrap();
    let sequence = Sequence::new(SALT, "0", Tier::Test).unwrap();
    let seeds = [
        sequence.key(0, 0, true).unwrap().seed,
        sequence.key(1, 1, true).unwrap().seed,
    ];

    // In the clear, the stored form holds the salts and the seeds.
    let clear = keeper.export().to_string();
    for secret in [SALT, own, &seeds[0], &seeds[1]] {
        assert!(clear.contains(secret));
    }

    // keripy's test pair: tests/app/test_keeping.py test_manager_with_aeid.
    let raw = b"h,#|\x8ap\"\x12\xc43t2\xa6\xe1\x18\x19\xf0f2,y\xc4\xc21@\xf5@\x15.\xa2\x1a\xcf";
    let seed = openkeri::cesr::encode("A", raw).unwrap();
    keeper.protect(&seed).unwrap();
    assert_eq!(
        keeper.aeid(),
        "BCa7mK96FwxkU0TdF54Yqg3qBDXUWpOhQ_Mtr7E77yZB"
    );
    let stored = keeper.export();
    let text = stored.to_string();
    for secret in [SALT, own, &seeds[0], &seeds[1], &seed] {
        assert!(!text.contains(secret), "a secret is stored in the clear");
    }
    // A salt is held as a `1AAH` cipher and a seed as a `P` cipher.
    assert!(stored["salt"].as_str().unwrap().starts_with("1AAH"));
    assert!(stored["secrets"][&pre].as_str().unwrap().starts_with('P'));
    assert!(stored["prefixes"][&pre]["salt"]
        .as_str()
        .unwrap()
        .starts_with("1AAH"));
    // The keeper still works: it has the seed in memory.
    assert_eq!(keeper.salt().unwrap().as_str(), SALT);
    assert!(verify(&pre, b"m", &keeper.sign(&pre, b"m").unwrap()[0].raw).unwrap());
    // A key made under protection is stored as a cipher too.
    let later = keeper
        .incept(&Terms {
            stem: Some("later"),
            ..Terms::default()
        })
        .unwrap();
    assert!(keeper.export()["secrets"][&later.keys[0]]
        .as_str()
        .unwrap()
        .starts_with('P'));

    // The stored form opens with the seed of its aeid and with nothing else.
    refused(
        Keeper::import_with(&stored, None, counting()).map(|_| ()),
        "needs the seed",
    );
    let wrong = openkeri::cesr::encode("A", &[7u8; 32]).unwrap();
    refused(
        Keeper::import_with(&stored, Some(&wrong), counting()).map(|_| ()),
        "not the seed of the keeper's aeid",
    );
    let mut back = Keeper::import_with(&stored, Some(&seed), counting()).unwrap();
    assert_eq!(back.salt().unwrap().as_str(), SALT);
    assert_eq!(back.record(&pre), keeper.record(&pre));
    assert_eq!(back.pidx(), 2);
    // It carries on where the first left off.
    let rotated = back.rotate(&pre, 1).unwrap();
    assert_eq!(
        rotated.keys,
        ["DHByVjuBrM1D9K71TuE5dq1HVDNS5-aLD-wcIlHiVoXX"]
    );
    let third = sequence.key(2, 2, true).unwrap().signer.public_key();
    assert_eq!(rotated.next, [key_digest(&third)]);
    // A stored form whose aeid was swapped for another does not open.
    let mut forged = stored.clone();
    forged["aeid"] = Signer::from_qb64(&wrong, false)
        .unwrap()
        .public_key()
        .into();
    refused(
        Keeper::import_with(&forged, Some(&wrong), counting()).map(|_| ()),
        "does not open",
    );

    // Protection moves to another pair, and comes off.
    back.protect(&wrong).unwrap();
    let moved = back.export();
    refused(
        Keeper::import_with(&moved, Some(&seed), counting()).map(|_| ()),
        "not the seed",
    );
    Keeper::import_with(&moved, Some(&wrong), counting()).unwrap();
    back.unprotect().unwrap();
    assert_eq!(back.aeid(), "");
    let open = back.export();
    assert_eq!(open["salt"], SALT);
    assert_eq!(
        Keeper::import_with(&open, None, counting())
            .unwrap()
            .salt()
            .unwrap()
            .as_str(),
        SALT
    );
    refused(
        Keeper::import_with(&serde_json::json!({ "aeid": "" }), None, counting()).map(|_| ()),
        "not well formed",
    );
}

#[test]
fn keys_made_at_random_come_back_from_their_seeds_only() {
    let mut keeper = keeper();
    let terms = Terms {
        algo: Algo::Randy,
        count: 2,
        next_count: 2,
        ..Terms::default()
    };
    let made = keeper.incept(&terms).unwrap();
    let pre = made.keys[0].clone();
    assert_eq!((made.keys.len(), made.next.len()), (2, 2));
    let record = keeper.record(&pre).unwrap().clone();
    assert_eq!(record.algo, Algo::Randy);
    assert_eq!(made.next[0], key_digest(&record.next.keys[0]));
    let mut all = [made.keys.clone(), record.next.keys.clone()].concat();
    all.dedup();
    assert_eq!(all.len(), 4);
    refused(
        keeper.reproduce(&pre, 0, 0, 1).map(|_| ()),
        "stored seeds only",
    );
    let rotated = keeper.rotate(&pre, 2).unwrap();
    assert_eq!(rotated.keys, record.next.keys);
    let signatures = keeper.sign(&pre, b"m").unwrap();
    assert!(verify(&rotated.keys[1], b"m", &signatures[1].raw).unwrap());
    // The stored form brings them back.
    let back = Keeper::import_with(&keeper.export(), None, counting()).unwrap();
    assert_eq!(
        back.signer(&rotated.keys[0]).unwrap().public_key(),
        rotated.keys[0]
    );
}

#[cfg(feature = "entropy")]
#[test]
fn salts_and_keys_come_from_the_operating_system() {
    let (a, b) = (keep::new_salt().unwrap(), keep::new_salt().unwrap());
    assert_ne!(a, b);
    assert_eq!(salt::raw(&a).unwrap().len(), 16);
    let mut first = Keeper::new(None, Tier::Test).unwrap();
    let mut second = Keeper::new(None, Tier::Test).unwrap();
    assert_ne!(first.salt().unwrap(), second.salt().unwrap());
    let one = first.incept(&Terms::default()).unwrap();
    let two = second.incept(&Terms::default()).unwrap();
    assert_ne!(one.keys, two.keys);
    // Each cipher uses bytes drawn once: the same secret seals to different ciphers.
    let seed = openkeri::cesr::encode("A", &[9u8; 32]).unwrap();
    first.protect(&seed).unwrap();
    let before = first.export()["salt"].clone();
    first.protect(&seed).unwrap();
    assert_ne!(first.export()["salt"], before);
}

#[test]
fn a_passcode_gives_the_pair_that_protects_a_keeper() {
    let code = "0123456789abcdefghijk";
    let (seed, aeid) = keep::passcode(code, Tier::Test).unwrap();
    assert!(seed.starts_with('A') && aeid.starts_with('B'));
    assert_eq!(Signer::from_qb64(&seed, false).unwrap().public_key(), aeid);
    // keripy's rule: the salt is `0AA` and the first 21 characters, stretched at the empty path.
    let raw = salt::raw(&format!("0AA{code}")).unwrap();
    assert_eq!(
        keep::at_path(&raw, "", Tier::Test, Algorithm::Ed25519, false)
            .unwrap()
            .seed,
        seed
    );
    assert_eq!(
        keep::passcode(&format!("{code}-and-more"), Tier::Test)
            .unwrap()
            .1,
        aeid
    );
    assert_ne!(
        keep::passcode("1123456789abcdefghijk", Tier::Test)
            .unwrap()
            .1,
        aeid
    );
    refused(keep::passcode("too short", Tier::Test), "at least 21");

    let mut keeper = keeper();
    let made = keeper.incept(&Terms::default()).unwrap();
    keeper.protect(&seed).unwrap();
    assert_eq!(keeper.aeid(), aeid);
    let stored = keeper.export();
    let (again, _) = keep::passcode(code, Tier::Test).unwrap();
    let back = Keeper::import_with(&stored, Some(&again), counting()).unwrap();
    back.signer(&made.keys[0]).unwrap();
}

#[test]
fn a_log_accepts_the_events_a_keeper_signs() {
    let mut keeper = keeper();
    let made = keeper
        .incept(&Terms {
            count: 2,
            next_count: 2,
            ..Terms::default()
        })
        .unwrap();
    let icp = incept(&Inception {
        keys: made.keys.clone(),
        threshold: Threshold::Simple(2),
        next: made.next.clone(),
        next_threshold: Threshold::Simple(2),
        ..Inception::single(&made.keys[0], &made.next[0])
    })
    .unwrap();
    let pre = icp.pre().to_string();
    keeper.rename(&made.keys[0], &pre).unwrap();
    let mut log = Log::new();
    let signatures = keeper.sign(&pre, &icp.raw).unwrap();
    assert_eq!(
        log.process(Message::new(icp.clone(), signatures)).unwrap(),
        Outcome::Accepted
    );

    let rotated = keeper.rotate(&pre, 2).unwrap();
    let rot = rotate(&Rotation {
        pre: pre.clone(),
        sn: 1,
        prior: icp.said().into(),
        keys: rotated.keys.clone(),
        threshold: Threshold::Simple(2),
        next: rotated.next.clone(),
        next_threshold: Threshold::Simple(2),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let signatures = keeper.sign(&pre, &rot.raw).unwrap();
    assert_eq!(
        log.process(Message::new(rot, signatures)).unwrap(),
        Outcome::Accepted
    );
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().keys, rotated.keys);
}
