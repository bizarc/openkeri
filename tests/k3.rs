//! Row K3 of the roadmap: the algorithms behind the codes. Digests other
//! than Blake3, ECDSA keys on two curves, and X25519 ciphers, each used by
//! the code that names it. The ECDSA values are keripy's test vectors; the
//! digests were computed with Python's hashlib.

use openkeri::cesr::{self, IndexedSignature};
use openkeri::cipher;
use openkeri::digest;
use openkeri::event::{incept, rotate, Inception, Message, Rotation};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{self, key_digest_as, Algorithm, Signer};
use openkeri::said::{self, Sad};
use openkeri::threshold::Threshold;

#[test]
fn each_digest_code_names_its_algorithm() {
    for expected in [
        "FL3dgTxjQjlyMXHvP-6YV5uUlk47scs-QnJiyMBo1SMZ",
        "GFCMXowyfBTi4acro07rRS83RYsgntY6KU2Zm0yGZ1mC",
        "HDqYXadP4iWyBFwXLWvTkL2FXwhuPp1SW0a_4kURQxUy",
        "ILp4Fr-PAc_qQUFA3l2uIiOwA2Gjlhd6nLQQ_2HyABWt",
        "0EC6gKU_mBxNDWonl7afEvbpTCEvFGhaxLdLErtv2_-i0X2HxTkqq3ktwlLV3kUzzJUY04qo2_GSWrkjhu3UAJkj",
        "0FC3UYULGlcWilaTzZJLawluCPYhgnRE9w2IT10CQNJxLhDhFukZKvPJGn7Fdkfjk0BXNAtM9AjVpWWS-CdO7FPw",
        "0GDdrzWhk2F6usxBc0muIEExEub6TompfqIKnu7mS1XTmiGSmSonT8GoNro8I6P-671FTUQjZDzoDiqayU-lTKSf",
    ] {
        let code = digest::code_of(expected).unwrap();
        assert_eq!(digest::digest(code, b"abc").unwrap(), expected);
        assert!(digest::holds(expected, b"abc").unwrap());
        assert!(!digest::holds(expected, b"abd").unwrap());
    }
    // Blake3: the 256-bit digest is the one the crate has always made, and the 512-bit one extends it.
    let short = cesr::decode(&digest::digest("E", b"abc").unwrap())
        .unwrap()
        .1;
    assert_eq!(digest::digest("E", b"abc").unwrap(), cesr::digest(b"abc"));
    let long = cesr::decode(&digest::digest("0D", b"abc").unwrap())
        .unwrap()
        .1;
    assert_eq!((long.len(), &long[..32]), (64, &short[..]));
    assert_eq!(digest::CODES.len(), 9);
    assert!(digest::digest("D", b"abc").is_err());
    assert!(digest::holds("DAAA", b"abc").is_err());
}

#[test]
fn a_said_is_checked_with_the_algorithm_its_code_names() {
    let map: Sad =
        serde_json::from_str(r#"{"v":"ACDC10JSON000000_","d":"","name":"Sue"}"#).unwrap();
    for code in digest::CODES {
        let done = said::saidify_as(&map, &["d"], code).unwrap();
        let held = done["d"].as_str().unwrap();
        assert_eq!(digest::code_of(held), Some(code));
        assert_eq!(held.len(), cesr::full_size(code).unwrap());
        assert!(said::verify(&done, &["d"]), "{code}");
        // The digest is of the map with `#` in the SAID's place, at the SAID's own length.
        let mut dummied = done.clone();
        dummied.insert("d".into(), "#".repeat(held.len()).into());
        assert!(digest::holds(held, said::serialize(&dummied).as_bytes()).unwrap());
        let mut changed = done.clone();
        changed.insert("name".into(), "Sam".into());
        assert!(!said::verify(&changed, &["d"]));
    }
    // A SAID made with one algorithm does not verify under the code of another.
    let done = said::saidify_as(&map, &["d"], "H").unwrap();
    let mut recoded = done.clone();
    recoded.insert(
        "d".into(),
        format!("I{}", &done["d"].as_str().unwrap()[1..]).into(),
    );
    assert!(!said::verify(&recoded, &["d"]));
}

#[test]
fn ecdsa_keys_and_signatures_match_keripy() {
    let seed = b"\x9f{\xa8\xa7\xa8C9\x96&\xfa\xb1\x99\xeb\xaa \xc4\x1bG\x11\xc4\xaeSAR\xc9\xbd\x04\x9d\x85)~\x93";
    let r1 = Signer::new(Algorithm::Secp256r1, seed, true).unwrap();
    assert_eq!(
        r1.public_key(),
        "1AAJA3cK_P2CDlh-_EMFPvyqTPI1POkw-dr14DANx5JEXDCZ"
    );
    let k1 = Signer::new(Algorithm::Secp256k1, seed, true).unwrap();
    assert_eq!(
        k1.public_key(),
        "1AABAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk"
    );
    // The same seed as a primitive, under the seed code of each curve.
    let from = |seed: &str| Signer::from_qb64(seed, true).unwrap().public_key();
    assert_eq!(
        from("QJ97qKeoQzmWJvqxmeuqIMQbRxHErlNBUsm9BJ2FKX6T"),
        r1.public_key()
    );
    assert_eq!(
        from("JJ97qKeoQzmWJvqxmeuqIMQbRxHErlNBUsm9BJ2FKX6T"),
        k1.public_key()
    );

    // A signature keripy's tests publish, over `abc`, with its key and seed.
    for (seed, key, signature) in [
        (
            "QDWGyaBNM2eF1eRq2mLwVMWl9DI_RsuSIwfg4nm35fUK",
            "1AAJAxaZvKBRj6Zss11rCpL2hJYoe7Zk6OhXaRW46poCBir_",
            "0ICM-rRAAdKrSrzFlouiZXbNUZ07QMM1IXOaG-gv4TAo4QeQCKZC1z82jJYy_wFkAxgIhbikl3a-nOTXxecF2lEj",
        ),
        (
            "JH-YCjvkRdeMyXmh7iYgnBdxFqum1vFqAeezzv7ibAYI",
            "1AABAtuYM4WoDrt8FV3dxkdqJAeafJZfBQ9i3i1HVptUKRZ5",
            "0CBfgMBa5HEyXffL2xvC9BHDBa_0vjt-rD6MFTqfpQo9aXVFkzTIliv-eY3RTpwfbKfIEtZ6bMV0n--NpyWilUfM",
        ),
    ] {
        let signer = Signer::from_qb64(seed, true).unwrap();
        assert_eq!(signer.public_key(), key);
        let raw = cesr::decode(signature).unwrap().1;
        assert!(keys::verify(key, b"abc", &raw).unwrap());
        assert!(!keys::verify(key, b"abd", &raw).unwrap());
        // The crate's own signature under the same key verifies and carries the same code.
        let own = signer.sign_qb64(b"abc");
        assert_eq!(&own[..2], &signature[..2]);
        assert!(keys::verify(key, b"abc", &cesr::decode(&own).unwrap().1).unwrap());
    }
    // A key of one curve does not verify a signature of the other.
    let other = k1.sign(b"abc");
    assert!(!keys::verify(&r1.public_key(), b"abc", &other).unwrap());
    // An Ed448 key is named by its code. Signing and verifying with it are in `k15.rs`.
    let ed448 = cesr::encode("1AAD", &[1u8; 57]).unwrap();
    assert_eq!(Algorithm::of_key(&ed448).unwrap(), (Algorithm::Ed448, true));
}

fn ecdsa(algorithm: Algorithm, n: u8, transferable: bool) -> Signer {
    Signer::new(algorithm, &[n; 32], transferable).unwrap()
}

#[test]
fn a_log_runs_on_ecdsa_keys_and_other_digests() {
    let first = ecdsa(Algorithm::Secp256k1, 1, true);
    let second = ecdsa(Algorithm::Secp256r1, 2, true);
    let third = Signer::from_seed(&[3; 32], true);
    let witnesses: Vec<Signer> = vec![
        ecdsa(Algorithm::Secp256r1, 11, false),
        ecdsa(Algorithm::Secp256k1, 12, false),
        Signer::from_seed(&[13; 32], false),
    ];

    // The first key is secp256k1; the next is committed to with SHA3-256.
    let mut terms = Inception::single(
        &first.public_key(),
        &key_digest_as("H", &second.public_key()).unwrap(),
    );
    terms.self_addressing = true;
    terms.witnesses = witnesses.iter().map(Signer::public_key).collect();
    terms.witness_threshold = 2;
    let icp = incept(&terms).unwrap();
    let mut message = Message::new(icp.clone(), vec![first.sign_indexed(&icp.raw, 0)]);
    message.witness_signatures = vec![IndexedSignature {
        index: 0,
        ..witnesses[0].sign_indexed(&icp.raw, 0)
    }];
    message.receipts = vec![(witnesses[1].public_key(), witnesses[1].sign(&icp.raw))];

    // The message carries each signature under the code of its algorithm, and reads back the same.
    let text = message.encode().unwrap();
    let attachments = &text[icp.raw.len()..];
    assert!(attachments.starts_with("-AABC"), "{}", &attachments[..8]);
    assert!(attachments.contains("-BABE"));
    assert!(attachments.contains(&format!("{}0C", witnesses[1].public_key())));
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);

    let mut log = Log::new();
    assert_eq!(log.process(message.clone()).unwrap(), Outcome::Accepted);
    // One witness is not enough, and a signature by the wrong curve's key is refused.
    let mut short = message.clone();
    short.receipts.clear();
    assert!(Log::new().process(short).is_err());
    let mut forged = message.clone();
    forged.signatures = vec![IndexedSignature {
        algorithm: Algorithm::Secp256k1,
        ..IndexedSignature::both(0, ecdsa(Algorithm::Secp256k1, 9, true).sign(&icp.raw))
    }];
    assert!(Log::new().process(forged).is_err());

    // Rotation to the secp256r1 key the inception committed to, committing to an Ed25519 key with SHA2-512.
    let rotation = |key: &Signer| {
        rotate(&Rotation {
            pre: icp.pre().into(),
            sn: 1,
            prior: icp.said().into(),
            keys: vec![key.public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest_as("0G", &third.public_key()).unwrap()],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 2,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap()
    };
    let witnessed = |event: &openkeri::event::Event, by: &Signer| {
        let mut message = Message::new(event.clone(), vec![by.sign_indexed(&event.raw, 0)]);
        message.receipts = witnesses[1..]
            .iter()
            .map(|w| (w.public_key(), w.sign(&event.raw)))
            .collect();
        message
    };
    // A key that was not committed to is refused, by the SHA3-256 commitment.
    let stranger = ecdsa(Algorithm::Secp256r1, 7, true);
    let wrong = rotation(&stranger);
    assert!(log
        .process(witnessed(&wrong, &stranger))
        .unwrap_err()
        .0
        .contains("committed"));
    let rot = rotation(&second);
    assert_eq!(
        log.process(witnessed(&rot, &second)).unwrap(),
        Outcome::Accepted
    );
    let state = log.kel(icp.pre()).unwrap().state().unwrap().clone();
    assert_eq!((state.sn, &state.keys[0][..4]), (1, "1AAJ"));

    // An identifier that is one ECDSA key that cannot rotate.
    let fixed = ecdsa(Algorithm::Secp256k1, 20, false);
    let mut terms = Inception::single(&fixed.public_key(), "");
    terms.next = vec![];
    terms.next_threshold = Threshold::Simple(0);
    terms.self_addressing = false;
    let basic = incept(&terms).unwrap();
    assert_eq!(basic.pre(), fixed.public_key());
    let message = Message::new(basic.clone(), vec![fixed.sign_indexed(&basic.raw, 0)]);
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    assert!(!log
        .kel(basic.pre())
        .unwrap()
        .state()
        .unwrap()
        .transferable());
}

#[test]
fn a_sealed_box_opens_only_with_the_private_key() {
    // keripy's test seed for the encryption key pair, and the seed and salt it encrypts.
    let seed = cesr::encode(
        "A",
        b"h,#|\x8ap\"\x12\xc43t2\xa6\xe1\x18\x19\xf0f2,y\xc4\xc21@\xf5@\x15.\xa2\x1a\xcf",
    )
    .unwrap();
    let signer = Signer::from_qb64(&seed, true).unwrap();
    let public = cipher::public_from_signing_key(&signer.public_key()).unwrap();
    let private = cipher::private_from_seed(&seed).unwrap();
    assert_eq!(
        (&public[..1], &private[..1], public.len(), private.len()),
        ("C", "O", 44, 44)
    );
    // The same public key from the non-transferable form of the signing key.
    let fixed = Signer::from_qb64(&seed, false).unwrap().public_key();
    assert_eq!(cipher::public_from_signing_key(&fixed).unwrap(), public);

    let secret = "ABg7MMQPKnZG-uOiRWVlH5ZvzilHheNYhtoE8NzeBsAr";
    let sealed = cipher::encrypt_secret(&public, secret, &[5u8; 32]).unwrap();
    assert_eq!((&sealed[..1], sealed.len()), ("P", 124));
    assert_eq!(
        cipher::decrypt(&sealed, &private).unwrap().as_slice(),
        secret.as_bytes()
    );
    let salt = "0AA2CGQNobs5jXCNoMATSody";
    let sealed_salt = cipher::encrypt_secret(&public, salt, &[6u8; 32]).unwrap();
    assert_eq!((&sealed_salt[..4], sealed_salt.len()), ("1AAH", 100));
    assert_eq!(
        cipher::decrypt(&sealed_salt, &private).unwrap().as_slice(),
        salt.as_bytes()
    );

    // Any bytes, under the family that says what the plaintext is.
    for (family, plain) in [
        ('C', &b"{\"v\":\"KERI10JSON00000f_\"}-AAB"[..]),
        ('D', secret.as_bytes()),
        ('E', &[1u8, 2, 3][..]),
    ] {
        let sealed = cipher::encrypt(family, &public, plain, &[7u8; 32]).unwrap();
        assert!(sealed[1..].starts_with(family), "{sealed}");
        assert_eq!(
            cipher::decrypt(&sealed, &private).unwrap().as_slice(),
            plain
        );
    }

    // Another key does not open it; a changed cipher does not open; other codes are not ciphers.
    let other = cipher::private_from_seed(&cesr::encode("A", &[8u8; 32]).unwrap()).unwrap();
    assert!(cipher::decrypt(&sealed, &other).is_err());
    let mut changed = sealed.clone().into_bytes();
    changed[60] = if changed[60] == b'A' { b'B' } else { b'A' };
    assert!(cipher::decrypt(&String::from_utf8(changed).unwrap(), &private).is_err());
    assert!(cipher::decrypt(secret, &private).is_err());
    assert!(cipher::encrypt('F', &public, b"x", &[7u8; 32]).is_err());
    assert!(cipher::public_from_signing_key(&sealed).is_err());
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The private key 1 has the curve's base point as its public key: the coordinates the
/// standards of the two curves print (SEC 2, section 2.4.1; FIPS 186-4, D.1.2.3).
#[test]
fn an_ecdsa_key_is_written_out_as_its_two_coordinates() {
    let mut one = [0u8; 32];
    one[31] = 1;
    for (algorithm, x, y) in [
        (
            Algorithm::Secp256k1,
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        ),
        (
            Algorithm::Secp256r1,
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        ),
    ] {
        for transferable in [true, false] {
            let key = Signer::new(algorithm, &one, transferable)
                .unwrap()
                .public_key();
            let (got_x, got_y) = keys::point(&key).unwrap();
            assert_eq!((got_x.to_vec(), got_y.to_vec()), (hex(x), hex(y)));
        }
        // Any other key: the compressed form is the first coordinate and the parity of the
        // second.
        let key = ecdsa(algorithm, 9, true).public_key();
        let (x, y) = keys::point(&key).unwrap();
        let (_, raw) = openkeri::cesr::decode(&key).unwrap();
        assert_eq!(raw[0], 2 + (y[31] & 1));
        assert_eq!(raw[1..], x);
    }
}

/// A key that is no point of its curve, and a key of an algorithm with no curve point of two
/// coordinates, have none.
#[test]
fn a_key_that_is_not_a_point_of_a_curve_has_no_coordinates() {
    // A first coordinate of all ones is above the field of either curve.
    for code in ["1AAB", "1AAJ"] {
        let mut raw = [0xffu8; 33];
        raw[0] = 2;
        let key = openkeri::cesr::encode(code, &raw).unwrap();
        let error = keys::point(&key).unwrap_err().to_string();
        assert!(error.contains("public key"), "{error}");
    }
    let ed25519 = Signer::from_seed(&[7; 32], true).public_key();
    let error = keys::point(&ed25519).unwrap_err().to_string();
    assert!(
        error.contains("not a point with two coordinates"),
        "{error}"
    );
    let ed448 = Signer::new(Algorithm::Ed448, &[7; 57], true)
        .unwrap()
        .public_key();
    assert!(keys::point(&ed448).is_err());
    assert!(keys::point("").is_err());
    assert!(keys::point("EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR").is_err());
}
