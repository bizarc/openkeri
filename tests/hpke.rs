//! HPKE base-mode ciphers under the `4F` family of codes (feature `hpke`): the test vector of
//! RFC 9180 for the suite, the Trust Spanning Protocol's own vector, the six codes, and what is
//! refused.

#![cfg(feature = "hpke")]

use openkeri::cesr::{self, Primitive};
use openkeri::cipher;
use proptest::prelude::*;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn once(hex: &str) -> [u8; 32] {
    unhex(hex).try_into().unwrap()
}

fn public(hex: &str) -> String {
    cesr::encode(cipher::PUBLIC, &unhex(hex)).unwrap()
}

fn private(hex: &str) -> String {
    cesr::encode(cipher::PRIVATE, &unhex(hex)).unwrap()
}

/// A key pair of this crate's own making, from an Ed25519 seed of the byte `n`.
fn pair(n: u8) -> (String, String) {
    let seed = cesr::encode("A", &[n; 32]).unwrap();
    let signer = openkeri::keys::Signer::from_seed(&[n; 32], true);
    (
        cipher::public_from_signing_key(&signer.public_key()).unwrap(),
        cipher::private_from_seed(&seed).unwrap().to_string(),
    )
}

fn refused<T>(result: openkeri::Result<T>, part: &str) {
    match result {
        Ok(_) => panic!("accepted, where a refusal with '{part}' was due"),
        Err(e) => assert!(e.0.contains(part), "refused with '{}', not '{part}'", e.0),
    }
}

// RFC 9180, appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode.
const RFC_INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const RFC_IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
const RFC_ENC: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
const RFC_PK_R: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
const RFC_SK_R: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
const RFC_PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
const RFC_AAD: &str = "436f756e742d30";
const RFC_CT: &str =
    "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28";

/// The first encryption of the vector (sequence number 0) is what a single call makes.
#[test]
fn sealing_and_opening_match_rfc_9180() {
    let (info, aad, plain) = (unhex(RFC_INFO), unhex(RFC_AAD), unhex(RFC_PT));
    let sealed =
        cipher::seal_base(&public(RFC_PK_R), &info, &aad, &plain, &once(RFC_IKM_E)).unwrap();
    assert_eq!(sealed[..32], unhex(RFC_ENC)[..]);
    assert_eq!(sealed[32..], unhex(RFC_CT)[..]);
    let opened = cipher::open_base(&private(RFC_SK_R), &info, &aad, &sealed).unwrap();
    assert_eq!(opened.as_slice(), plain);

    // The later encryptions of the vector are of a context kept open, which is not built: the
    // second one does not open as a single call's.
    let mut second = unhex(RFC_ENC);
    second.extend(unhex(
        "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
    ));
    refused(
        cipher::open_base(&private(RFC_SK_R), &info, b"Count-1", &second),
        "does not open",
    );
}

// The Trust Spanning Protocol, Release 1.0, appendix A, "direct-hpke-base": alice to bob. The
// specification gives the keys in Base64; they are in hexadecimal here.
const TSP_MESSAGE: &str = "-EBYYTSP-BAA4BATZGlkOnBlZXI6NHpRbVVMNjFOYzFGN2lvaUt4SE5xd25KWFg0c3JoRnNLS1BvNlRyQ21oTTNkZnBx4BATZGlkOnBlZXI6NHpRbVptQ0FzRzdqMWV3VGpYanRkZHd1amlrMzNDRTJjTWJZU1BhZ3BNaVludDFB4FAt1T4oA1pSbehBiIwnoXFGA24kgHowT34VdE95wF9qjStBspw4fIkbu9GOQVW07qbNMjem9i6wNJXO6NhuEfPo-jSM2IP6iUTRBAoc96gQHCDKDVyMkTQdM7jaXZx9VD0D6c-dxuJXe4-KNZaQ4MMAYaGCpFQ-B5wfHmsk14WV1x_gDULqviid-CAX-KAWBACcDk1sZY8TSif4hGKZ6IMsQllDLVoEzTuLH3hwyOFjEIV5hyscSeYZd_hfMo7O2SPmhjCw03xBh0qf6ZtLilIO";
const TSP_PAYLOAD: &str = "-ZAcXSCS4BATZGlkOnBlZXI6NHpRbVVMNjFOYzFGN2lvaUt4SE5xd25KWFg0c3JoRnNLS1BvNlRyQ21oTTNkZnBx4BAA-AAF5BAEAGhlbGxvIHdvcmxk";
const TSP_IKM_E: &str = "ce67cf652df565e71589dfb40af1b4c7b60fc31930cbff132ea8200dcc140c98";
const TSP_BOB_PK: &str = "7367c120825666024534a674492ee4eb743fef7916d679f06807f6bc86fe9860";
const TSP_BOB_SK: &str = "8fde760e5a444b8584692ad8ef63d9c0e8b58f4df99bd885c6c661fce29f70e1";

/// The message's cipher is made again byte for byte and opens to the payload. Its associated
/// data are the version and the two identifiers in the binary domain, which is the envelope
/// before the cipher without its own count code, and its `info` is `YTSP-`.
#[test]
fn the_trust_spanning_protocols_vector_is_made_again_and_opens() {
    let start = TSP_MESSAGE.find("4FAt").unwrap();
    let end = TSP_MESSAGE.find("-CAX").unwrap();
    let aad = cesr::b64_decode(&TSP_MESSAGE[4..start]).unwrap();
    let cipher_text = &TSP_MESSAGE[start..end];
    let payload = cesr::b64_decode(TSP_PAYLOAD).unwrap();

    let made = cipher::encrypt_hpke(
        &public(TSP_BOB_PK),
        b"YTSP-",
        &aad,
        &payload,
        &once(TSP_IKM_E),
    )
    .unwrap();
    assert_eq!(made, cipher_text);
    let opened = cipher::decrypt_hpke(cipher_text, &private(TSP_BOB_SK), b"YTSP-", &aad).unwrap();
    assert_eq!(opened.as_slice(), payload);

    // The same bytes as text are not the associated data.
    refused(
        cipher::decrypt_hpke(
            cipher_text,
            &private(TSP_BOB_SK),
            b"YTSP-",
            &TSP_MESSAGE.as_bytes()[4..start],
        ),
        "does not open",
    );
}

/// What the code holds is 48 bytes more than the plaintext, so the plaintext's size picks the
/// code: by its remainder in threes, and the long form from 4,096 triplets on.
#[test]
fn each_of_the_six_codes_is_computed_and_read_back() {
    let (public, private) = pair(1);
    let cases = [
        (0usize, "4F"),
        (2, "5F"),
        (1, "6F"),
        (12_237, "4F"),
        (12_240, "7AAF"),
        (12_242, "8AAF"),
        (12_241, "9AAF"),
    ];
    for (size, code) in cases {
        let plain: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let text =
            cipher::encrypt_hpke(&public, b"info", b"aad", &plain, &[size as u8; 32]).unwrap();
        let (primitive, used) = Primitive::parse_text(&text).unwrap();
        assert_eq!(
            (primitive.code.as_str(), used),
            (code, text.len()),
            "{size}"
        );
        assert_eq!(primitive.raw.len(), size + 48);
        // The binary domain holds the same primitive.
        let binary = cesr::b64_decode(&text).unwrap();
        let (again, taken) = Primitive::parse_binary(&binary).unwrap();
        assert_eq!((again, taken), (primitive, binary.len()));
        let opened = cipher::decrypt_hpke(&text, &private, b"info", b"aad").unwrap();
        assert_eq!(opened.as_slice(), plain, "{size}");
    }
}

#[test]
fn a_cipher_opens_only_with_its_key_info_and_associated_data() {
    let (public, private) = pair(1);
    let (_, other) = pair(2);
    let text = cipher::encrypt_hpke(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    assert_eq!(
        cipher::decrypt_hpke(&text, &private, b"info", b"aad")
            .unwrap()
            .as_slice(),
        b"plain"
    );
    refused(
        cipher::decrypt_hpke(&text, &other, b"info", b"aad"),
        "does not open",
    );
    refused(
        cipher::decrypt_hpke(&text, &private, b"inf0", b"aad"),
        "does not open",
    );
    refused(
        cipher::decrypt_hpke(&text, &private, b"info", b"aae"),
        "does not open",
    );
    refused(
        cipher::decrypt_hpke(&text, &private, b"", b"aad"),
        "does not open",
    );
    refused(
        cipher::decrypt_hpke(&text, &private, b"info", b""),
        "does not open",
    );
    // The two inputs are not one input cut anywhere.
    refused(
        cipher::decrypt_hpke(&text, &private, b"infoa", b"ad"),
        "does not open",
    );
}

#[test]
fn a_changed_bit_anywhere_is_refused() {
    let (public, private) = pair(1);
    let sealed = cipher::seal_base(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    assert_eq!(sealed.len(), 32 + 5 + 16);
    for at in 0..sealed.len() {
        for bit in 0..8 {
            let mut changed = sealed.clone();
            changed[at] ^= 1 << bit;
            // X25519 does not read the top bit of the encapsulated key's last byte: the key
            // agreed is the same, and the cipher is refused all the same, because the bytes of
            // the encapsulated key are part of what the shared secret is made from.
            refused(
                cipher::open_base(&private, b"info", b"aad", &changed),
                "does not open",
            );
        }
    }
}

#[test]
fn a_cipher_shorter_than_a_key_and_a_tag_is_refused() {
    let (public, private) = pair(1);
    let sealed = cipher::seal_base(&public, b"info", b"aad", b"", &[9; 32]).unwrap();
    assert_eq!(sealed.len(), 48);
    assert!(cipher::open_base(&private, b"info", b"aad", &sealed)
        .unwrap()
        .is_empty());
    for size in 0..48 {
        refused(
            cipher::open_base(&private, b"info", b"aad", &sealed[..size]),
            "at least an encapsulated key and a tag",
        );
    }
    // Under a code as well.
    let short = Primitive::variable('F', &sealed[..47])
        .unwrap()
        .text()
        .unwrap();
    refused(
        cipher::decrypt_hpke(&short, &private, b"info", b"aad"),
        "at least an encapsulated key and a tag",
    );
    // A plaintext cut short, or with bytes added, does not open.
    let sealed = cipher::seal_base(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    refused(
        cipher::open_base(&private, b"info", b"aad", &sealed[..sealed.len() - 1]),
        "does not open",
    );
    let mut longer = sealed.clone();
    longer.push(0);
    refused(
        cipher::open_base(&private, b"info", b"aad", &longer),
        "does not open",
    );
}

#[test]
fn another_code_is_not_an_hpke_cipher_and_an_hpke_cipher_is_not_a_sealed_box() {
    let (public, private) = pair(1);
    let hpke = cipher::encrypt_hpke(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    refused(
        cipher::decrypt(&hpke, &private),
        "not a sealed box cipher code",
    );

    // The same bytes under each sealed box family, the bytes family and a fixed-size code.
    let raw = Primitive::parse_text(&hpke).unwrap().0.raw;
    for family in ['A', 'B', 'C', 'D', 'E'] {
        let other = Primitive::variable(family, &raw).unwrap().text().unwrap();
        refused(
            cipher::decrypt_hpke(&other, &private, b"info", b"aad"),
            "not an HPKE base cipher code",
        );
    }
    // `1AAF` is a tag of four characters and ends in `F`: it is not of the family.
    let tag = Primitive::tag("abcd").unwrap().text().unwrap();
    assert!(tag.starts_with("1AAF"));
    refused(
        cipher::decrypt_hpke(&tag, &private, b"info", b"aad"),
        "not an HPKE base cipher code",
    );
    // A sealed box of this crate is refused too.
    let sealed_box = cipher::encrypt('E', &public, b"plain", &[9; 32]).unwrap();
    refused(
        cipher::decrypt_hpke(&sealed_box, &private, b"info", b"aad"),
        "not an HPKE base cipher code",
    );
    // Anything after the primitive, and a primitive cut short.
    refused(
        cipher::decrypt_hpke(&format!("{hpke}AAAA"), &private, b"info", b"aad"),
        "not an HPKE base cipher code",
    );
    assert!(cipher::decrypt_hpke(&hpke[..hpke.len() - 4], &private, b"info", b"aad").is_err());
    assert!(cipher::decrypt_hpke("", &private, b"info", b"aad").is_err());
}

#[test]
fn keys_under_other_codes_are_refused() {
    let (public, private) = pair(1);
    let seed = cesr::encode("A", &[1; 32]).unwrap();
    let signing = openkeri::keys::Signer::from_seed(&[1; 32], true).public_key();
    let sealed = cipher::seal_base(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    // A signing key, a private key and a seed are not what one seals to.
    for key in [signing.as_str(), private.as_str(), seed.as_str(), ""] {
        assert!(cipher::seal_base(key, b"info", b"aad", b"plain", &[9; 32]).is_err());
        assert!(cipher::encrypt_hpke(key, b"info", b"aad", b"plain", &[9; 32]).is_err());
    }
    // A public key, a signing key and a seed are not what one opens with.
    for key in [public.as_str(), signing.as_str(), seed.as_str(), ""] {
        assert!(cipher::open_base(key, b"info", b"aad", &sealed).is_err());
    }
}

/// RFC 9180, section 7.1.4: an X25519 exchange whose result is all zeros is refused. The
/// points of small order give it, whatever the other key is.
#[test]
fn a_key_of_small_order_is_refused_on_both_sides() {
    let (public, private) = pair(1);
    let small = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let sealed = cipher::seal_base(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    for point in small {
        refused(
            cipher::seal_base(&self::public(point), b"info", b"aad", b"plain", &[9; 32]),
            "could not be sealed",
        );
        let mut forged = unhex(point);
        forged.extend_from_slice(&sealed[32..]);
        refused(
            cipher::open_base(&private, b"info", b"aad", &forged),
            "does not open",
        );
    }
}

/// The 32 bytes decide the encapsulated key and nothing else does; the same call makes the
/// same cipher.
#[test]
fn the_once_only_bytes_decide_the_encapsulated_key() {
    let (public, _) = pair(1);
    let (other, _) = pair(2);
    let a = cipher::seal_base(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    let again = cipher::seal_base(&public, b"info", b"aad", b"plain", &[9; 32]).unwrap();
    let b = cipher::seal_base(&other, b"x", b"y", b"z", &[9; 32]).unwrap();
    let c = cipher::seal_base(&public, b"info", b"aad", b"plain", &[8; 32]).unwrap();
    assert_eq!(a, again);
    assert_eq!(a[..32], b[..32]);
    assert_ne!(a[..32], c[..32]);
    assert_ne!(a[32..], c[32..]);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn what_is_sealed_opens_and_only_as_it_was_sealed(
        seed in any::<u8>(),
        once in any::<[u8; 32]>(),
        info in proptest::collection::vec(any::<u8>(), 0..40),
        aad in proptest::collection::vec(any::<u8>(), 0..200),
        plain in proptest::collection::vec(any::<u8>(), 0..600),
        at in any::<proptest::sample::Index>(),
        bit in 0u8..8,
    ) {
        let (public, private) = pair(seed);
        let text = cipher::encrypt_hpke(&public, &info, &aad, &plain, &once).unwrap();
        let (primitive, used) = Primitive::parse_text(&text).unwrap();
        prop_assert_eq!(used, text.len());
        prop_assert!(primitive.code.ends_with('F'));
        prop_assert_eq!(primitive.raw.len(), plain.len() + 48);
        let opened = cipher::decrypt_hpke(&text, &private, &info, &aad).unwrap();
        prop_assert_eq!(opened.as_slice(), &plain[..]);

        // One bit of the cipher, of the info or of the associated data.
        let mut changed = primitive.raw.clone();
        let i = at.index(changed.len());
        changed[i] ^= 1 << bit;
        prop_assert!(cipher::open_base(&private, &info, &aad, &changed).is_err());
        for (which, bytes) in [(0, &info), (1, &aad)] {
            let mut other = bytes.clone();
            if other.is_empty() {
                other.push(0);
            } else {
                let i = at.index(other.len());
                other[i] ^= 1 << bit;
            }
            let (info, aad) = if which == 0 { (&other, &aad) } else { (&info, &other) };
            prop_assert!(cipher::open_base(&private, info, aad, &primitive.raw).is_err());
        }
    }

    #[test]
    fn bytes_that_were_never_sealed_do_not_open(
        seed in any::<u8>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let (_, private) = pair(seed);
        prop_assert!(cipher::open_base(&private, b"info", b"aad", &bytes).is_err());
        if let Ok(primitive) = Primitive::variable('F', &bytes) {
            let text = primitive.text().unwrap();
            prop_assert!(cipher::decrypt_hpke(&text, &private, b"info", b"aad").is_err());
        }
    }
}

fn ask(operation: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::from_str(&openkeri::api::call(operation, &arguments.to_string())).unwrap()
}

fn b64(bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({ "bytes": cesr::b64_encode(bytes) })
}

/// The JSON interface opens the cipher of RFC 9180's vector with the vector's private key, and
/// what it seals opens again. The plaintext, `info` and associated data of the vector are text.
#[test]
fn the_interface_opens_the_vector_of_rfc_9180_and_what_it_seals() {
    use serde_json::json;
    let text = |hex: &str| String::from_utf8(unhex(hex)).unwrap();
    let (info, aad, plain) = (text(RFC_INFO), text(RFC_AAD), text(RFC_PT));
    assert_eq!(plain, "Beauty is truth, truth beauty");
    let sealed = [unhex(RFC_ENC), unhex(RFC_CT)].concat();
    let cipher = Primitive::variable('F', &sealed).unwrap().text().unwrap();
    let open = json!({ "cipher": cipher, "private": private(RFC_SK_R), "info": info, "aad": aad });
    assert_eq!(
        ask("hpke.open", open.clone()),
        json!({ "plain": plain, "ok": true })
    );
    // Text and bytes are one argument in two forms.
    let mut as_bytes = open.clone();
    as_bytes["info"] = b64(info.as_bytes());
    as_bytes["aad"] = b64(aad.as_bytes());
    assert_eq!(ask("hpke.open", as_bytes)["plain"], plain);

    // Under other associated data, with none, and with another key, it does not open.
    for (name, value) in [
        ("aad", json!("Count-1")),
        ("aad", json!(null)),
        ("info", json!("")),
        ("private", json!(pair(9).1)),
    ] {
        let mut other = open.clone();
        other[name] = value;
        let answer = ask("hpke.open", other);
        assert_eq!(answer["ok"], false, "{name}");
        assert!(answer["error"].as_str().unwrap().contains("does not open"));
    }

    // What the interface seals to the vector's public key opens with its private key, and two
    // calls give two ciphers.
    let seal = json!({ "public": public(RFC_PK_R), "plain": plain, "info": info, "aad": aad });
    let (one, two) = (ask("hpke.seal", seal.clone()), ask("hpke.seal", seal));
    assert_eq!(one["ok"], true, "{one}");
    assert_ne!(one["cipher"], two["cipher"]);
    // 77 bytes: the encapsulated key, the 29 of the plaintext and the tag.
    assert!(one["cipher"].as_str().unwrap().starts_with("5F"));
    for made in [one, two] {
        let mut open = open.clone();
        open["cipher"] = made["cipher"].clone();
        assert_eq!(ask("hpke.open", open)["plain"], plain);
    }
}

/// The keys of `hpke.key` are those of `cipher`, a plaintext that is not text comes back as
/// bytes, and what cannot be read is refused.
#[test]
fn the_interface_gives_keys_and_refuses_what_it_cannot_read() {
    use serde_json::json;
    let seed = cesr::encode("A", &[3; 32]).unwrap();
    let signing = openkeri::keys::Signer::from_seed(&[3; 32], true).public_key();
    let (public, private) = pair(3);
    let keys = ask("hpke.key", json!({ "seed": seed }));
    assert_eq!(
        keys,
        json!({ "public": public, "private": private, "ok": true })
    );
    assert_eq!(
        ask("hpke.key", json!({ "key": signing })),
        json!({ "public": public, "ok": true })
    );

    // With no `info` and no associated data, and a plaintext that is not UTF-8.
    let raw = [0xff, 0x00, 0xfe];
    let sealed = ask("hpke.seal", json!({ "public": public, "plain": b64(&raw) }));
    assert!(sealed["cipher"].as_str().unwrap().starts_with("4F"));
    let opened = ask(
        "hpke.open",
        json!({ "cipher": sealed["cipher"], "private": private }),
    );
    assert_eq!(opened, json!({ "plain": b64(&raw), "ok": true }));
    let empty = ask("hpke.seal", json!({ "public": public, "plain": "" }));
    let opened = ask(
        "hpke.open",
        json!({ "cipher": empty["cipher"], "private": private }),
    );
    assert_eq!(opened["plain"], "");

    for (operation, arguments) in [
        ("hpke.key", json!({})),
        ("hpke.key", json!({ "seed": seed, "key": signing })),
        ("hpke.key", json!({ "key": public })),
        ("hpke.key", json!({ "seed": signing })),
        ("hpke.seal", json!({ "public": public })),
        ("hpke.seal", json!({ "public": signing, "plain": "a" })),
        ("hpke.seal", json!({ "public": private, "plain": "a" })),
        ("hpke.seal", json!({ "public": public, "plain": 7 })),
        (
            "hpke.seal",
            json!({ "public": public, "plain": "a", "aad": 7 }),
        ),
        ("hpke.open", json!({ "cipher": sealed["cipher"] })),
        (
            "hpke.open",
            json!({ "cipher": sealed["cipher"], "private": public }),
        ),
        ("hpke.open", json!({ "cipher": public, "private": private })),
        (
            "hpke.open",
            json!({ "cipher": format!("{}AAAA", sealed["cipher"].as_str().unwrap()), "private": private }),
        ),
    ] {
        let answer = ask(operation, arguments.clone());
        assert_eq!(answer["ok"], false, "{operation} {arguments}: {answer}");
        // A refusal quotes no key.
        let why = answer["error"].as_str().unwrap();
        assert!(!why.contains(&private) && !why.contains(&seed), "{why}");
    }
}
