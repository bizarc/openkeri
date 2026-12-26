//! Secrets are gone from memory once their owner is dropped: seeds, salts, passcodes, and the
//! keys made from them. Each piece of work below handles one or more secrets and ends; none of
//! the memory it gave back may hold a part of one (`support/freed.rs`).

#[path = "support/freed.rs"]
mod freed;

use freed::{freed_by, holds, Freed};
use openkeri::cesr;
use openkeri::cipher;
use openkeri::codes::{self, Codes};
use openkeri::keep::{self, Derived, Keeper, Sequence, Terms};
use openkeri::keys::{Algorithm, Signer};
use openkeri::salt::{self, Tier};
use openkeri::store::{Memory, Store, Stored};
use serde_json::{json, Value};

#[global_allocator]
static ALLOCATOR: Freed = Freed;

/// Bytes that look like no others here, and are the same in each run.
fn bytes<const N: usize>(name: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let digest = cesr::decode(&cesr::digest(name.as_bytes())).unwrap().1;
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = digest[i % 32] ^ (i / 32) as u8;
    }
    out
}

/// A secret with a name, in the forms this crate gives it: its bytes, and its primitive.
struct Secret {
    name: &'static str,
    forms: Vec<Vec<u8>>,
}

fn secret(name: &'static str, forms: &[&[u8]]) -> Secret {
    let forms = forms.iter().map(|f| f.to_vec()).collect();
    Secret { name, forms }
}

/// A primitive that is a secret, as text and as the bytes it carries.
fn primitive(name: &'static str, text: &str) -> Secret {
    secret(name, &[text.as_bytes(), &cesr::decode(text).unwrap().1])
}

/// Does the work, and fails where the memory it freed holds a part of a secret.
#[track_caller]
fn leaves_none<T>(secrets: &[Secret], work: impl FnOnce() -> T) {
    let ((), held) = freed_by(|| drop(work()));
    let left: Vec<&str> = secrets
        .iter()
        .filter(|s| s.forms.iter().any(|form| holds(&held, form)))
        .map(|s| s.name)
        .collect();
    assert!(left.is_empty(), "left in freed memory: {}", left.join(", "));
}

fn text_of(code: &str, name: &str) -> String {
    match code {
        "0A" => cesr::encode(code, &bytes::<16>(name)).unwrap(),
        _ => cesr::encode(code, &bytes::<32>(name)).unwrap(),
    }
}

/// The search finds what is there: a secret dropped as it is, a part of one that a growing
/// buffer left, one in Base64, and one on the heap in a box.
#[test]
fn a_secret_that_is_not_wiped_is_found() {
    let salt = text_of("0A", "control");
    let wanted = [primitive("salt", &salt)];
    let found = |work: &dyn Fn()| {
        let held = freed_by(work).1;
        wanted[0].forms.iter().any(|form| holds(&held, form))
    };
    assert!(found(&|| drop(salt.clone())));
    assert!(found(&|| {
        let mut grown = zeroize::Zeroizing::new(String::with_capacity(16));
        salt.chars().for_each(|c| grown.push(c));
    }));
    assert!(found(&|| drop(cesr::b64_encode(
        format!("x{salt}").as_bytes()
    ))));
    assert!(found(&|| drop(Box::new(bytes::<16>("control")))));
    assert!(!found(&|| drop(zeroize::Zeroizing::new(salt.clone()))));
    assert!(!found(&|| ()));
}

#[test]
fn a_signer_of_each_algorithm() {
    for (algorithm, code) in [
        (Algorithm::Ed25519, "A"),
        (Algorithm::Secp256k1, "J"),
        (Algorithm::Secp256r1, "Q"),
    ] {
        let seed = text_of(code, algorithm.name());
        leaves_none(&[primitive("seed", &seed)], || {
            let signer = Box::new(Signer::from_qb64(&seed, true).unwrap());
            signer.sign_qb64(b"message");
        });
    }
    let seed = bytes::<57>("ed448");
    leaves_none(&[secret("Ed448 seed", &[&seed])], || {
        let signer = Box::new(Signer::new(Algorithm::Ed448, &seed, true).unwrap());
        signer.sign_qb64(b"message");
    });
}

#[test]
fn a_seed_that_is_refused() {
    let seed = text_of("J", "of another algorithm");
    let salt = text_of("0A", "in place of a seed");
    let wanted = [primitive("seed", &seed), primitive("salt", &salt)];
    let cut = format!("{}!", &seed[..43]);
    let raw = bytes::<16>("in place of a seed");
    leaves_none(&wanted, || {
        assert!(cesr::decode_as("A", &seed).is_err());
        assert!(Signer::from_qb64(&salt, true).is_err());
        assert!(cipher::private_from_seed(&seed).is_err());
        assert!(cesr::encode("B", &raw).is_err());
        assert!(cesr::decode(&cut).is_err());
    });
}

#[test]
fn keys_stretched_from_a_salt() {
    let salt = text_of("0A", "sequence");
    let made = Sequence::new(&salt, "stem", Tier::Test).unwrap();
    let seed = made.key(0, 0, true).unwrap().seed.to_string();
    let wanted = [primitive("salt", &salt), primitive("seed", &seed)];
    leaves_none(&wanted, || {
        let sequence = Sequence::new(&salt, "stem", Tier::Test).unwrap();
        let copy = Box::new(sequence.clone());
        copy.keys(0, 0, 2, true).unwrap()
    });
}

#[test]
fn keys_derived_from_a_passkey_or_a_recovery_code() {
    let code = bytes::<32>("recovery code");
    let made = Derived::new(&code, keep::RECOVERY_STEM).unwrap();
    let seed = made.key(0, 0, true).unwrap().seed.to_string();
    let wanted = [secret("code", &[&code]), primitive("seed", &seed)];
    leaves_none(&wanted, || {
        let derived = Derived::new(&code, keep::RECOVERY_STEM).unwrap();
        let copy = Box::new(derived.clone());
        copy.keys(0, 0, 2, true).unwrap()
    });
    // More than one block, so that the buffers are used again.
    let long = keep::hkdf_sha256(&code, &[], b"info", 100).unwrap();
    leaves_none(&[secret("derived bytes", &[&long[..]])], || {
        keep::hkdf_sha256(&code, &[], b"info", 100).unwrap()
    });
}

#[test]
fn a_passcode() {
    let code = "MFlkd2hZTnZtR3JqS1pYc";
    let (seed, _) = keep::passcode(code, Tier::Test).unwrap();
    let wanted = [
        secret("passcode", &[code.as_bytes()]),
        primitive("seed", &seed),
    ];
    leaves_none(&wanted, || keep::passcode(code, Tier::Test).unwrap());
}

#[test]
fn a_private_key_that_opens_a_sealed_box() {
    let seed = text_of("A", "box");
    let salt = text_of("0A", "sealed");
    let signer = Signer::from_qb64(&seed, false).unwrap();
    let public = cipher::public_from_signing_key(&signer.public_key()).unwrap();
    let private = cipher::private_from_seed(&seed).unwrap();
    let once = bytes::<32>("once");
    let wanted = [
        primitive("seed", &seed),
        primitive("private key", &private),
        primitive("sealed salt", &salt),
        secret("ephemeral key", &[&once]),
    ];
    leaves_none(&wanted, || {
        let sealed = cipher::encrypt_secret(&public, &salt, &once).unwrap();
        let private = cipher::private_from_seed(&seed).unwrap();
        let opened = cipher::decrypt(&sealed, &private).unwrap();
        assert_eq!(&opened[..], salt.as_bytes());
        signer.decrypt(&sealed).unwrap()
    });
}

/// An HPKE cipher of a secret, sealed and opened.
#[cfg(feature = "hpke")]
#[test]
fn an_hpke_cipher_sealed_and_opened() {
    let salt = text_of("0A", "hpke");
    let seed = text_of("A", "hpke seed");
    let public =
        cipher::public_from_signing_key(&Signer::from_qb64(&seed, true).unwrap().public_key())
            .unwrap();
    let wanted = [primitive("salt", &salt), primitive("seed", &seed)];
    leaves_none(&wanted, || {
        let sealed = cipher::encrypt_hpke(&public, b"i", b"a", salt.as_bytes(), &[7; 32]).unwrap();
        let private = cipher::private_from_seed(&seed).unwrap();
        let opened = cipher::decrypt_hpke(&sealed, &private, b"i", b"a").unwrap();
        assert_eq!(&opened[..], salt.as_bytes());
    });
}

/// A keeper's life, with its secrets in the clear and then under protection: made, used,
/// protected, written, read back, and every key erased.
#[test]
fn a_keeper() {
    let salt = text_of("0A", "keeper");
    let own = text_of("0A", "an identifier's own salt");
    let aeid = text_of("A", "aeid");
    let again = text_of("A", "the next aeid");
    let seeds: Vec<String> = {
        let sequence = Sequence::new(&salt, "0", Tier::Test).unwrap();
        let other = Sequence::new(&own, "own", Tier::Test).unwrap();
        (0..4)
            .map(|i| sequence.key(i, i, true).unwrap().seed.to_string())
            .chain([other.key(0, 0, true).unwrap().seed.to_string()])
            .collect()
    };
    let mut wanted = vec![
        primitive("salt", &salt),
        primitive("own salt", &own),
        primitive("aeid seed", &aeid),
        primitive("next aeid seed", &again),
    ];
    wanted.extend(seeds.iter().map(|s| primitive("a signing seed", s)));
    leaves_none(&wanted, || {
        let mut keeper = Keeper::new(Some(&salt), Tier::Test).unwrap();
        let first = keeper.incept(&Terms::default()).unwrap().keys[0].clone();
        let terms = Terms {
            salt: Some(&own),
            stem: Some("own"),
            ..Default::default()
        };
        let second = keeper.incept(&terms).unwrap().keys[0].clone();
        keeper.rotate(&first, 1).unwrap();
        keeper.protect(&aeid).unwrap();
        keeper.rotate(&first, 1).unwrap();
        keeper.sign(&first, b"message").unwrap();
        keeper.reproduce(&first, 0, 0, 1).unwrap();
        drop(keeper.salt().unwrap());
        keeper.protect(&again).unwrap();
        // Protected, its stored form holds ciphers, and opens with the seed.
        let form = keeper.export();
        drop(Keeper::import(&form, Some(&again)).unwrap());
        keeper.unprotect().unwrap();
        keeper.forget(&second).unwrap();
        keeper
    });
}

#[test]
fn a_keeper_in_the_clear_behind_a_store() {
    let salt = text_of("0A", "stored in the clear");
    let sequence = Sequence::new(&salt, "0", Tier::Test).unwrap();
    let seed = sequence.key(0, 0, true).unwrap().seed.to_string();
    let wanted = [primitive("salt", &salt), primitive("seed", &seed)];
    leaves_none(&wanted, || {
        let keeper = Keeper::new(Some(&salt), Tier::Test).unwrap();
        let mut held = Stored::new(keeper, Memory::new()).unwrap();
        held.update(|k| k.incept(&Terms::default()).map(drop))
            .unwrap()
            .unwrap();
        let (_, store) = held.into_parts();
        let opened = Stored::open(
            store,
            |s: &Memory| Ok(Keeper::open(s, None)?.expect("held")),
        )
        .unwrap();
        let (_, mut store) = opened.into_parts();
        let table = store.tables().next().unwrap().to_string();
        store
            .apply(&[openkeri::store::Change::delete(&table, b"keeper".to_vec())])
            .unwrap();
    });
}

#[test]
fn a_new_salt() {
    use std::sync::{Arc, Mutex};
    // The salt is known to the test through the source that gave it.
    let given = Arc::new(Mutex::new(bytes::<16>("from the source")));
    let raw = *given.lock().unwrap();
    let kept = Arc::clone(&given);
    leaves_none(&[secret("salt", &[&raw])], || {
        let source = Box::new(move |out: &mut [u8]| {
            out.copy_from_slice(&given.lock().unwrap()[..out.len()]);
            Ok(())
        });
        Keeper::with_source(None, Tier::Test, source).unwrap()
    });
    drop(kept);
    let (salt, held) = freed_by(|| {
        let salt = keep::new_salt().unwrap();
        salt.bytes().map(|b| b ^ 0x55).collect::<Vec<u8>>()
    });
    let salt: Vec<u8> = salt.iter().map(|b| b ^ 0x55).collect();
    assert!(!holds(&held, &salt), "a new salt is left in freed memory");
}

#[test]
fn the_secret_of_a_witness_code() {
    let own = codes::base32_encode(&bytes::<20>("code secret"));
    let raw = codes::base32_decode(&own).unwrap();
    let signer = Signer::from_seed(&bytes::<32>("witness"), false);
    let controller = Signer::from_seed(&bytes::<32>("controller"), true).public_key();
    let now = "2026-12-24T10:00:00.000000+00:00";
    let wanted = [secret("code secret", &[own.as_bytes(), &raw])];
    let cut = format!("{}!", &own[..31]);
    leaves_none(&wanted, || {
        let mut held = Codes::default();
        held.admit("Epre", now);
        held.issue(
            &signer.public_key(),
            "Epre",
            std::slice::from_ref(&controller),
            Some(&own),
        )
        .unwrap();
        let header = codes::authorization(&own, now).unwrap();
        assert!(held.check(&signer, "Epre", &header, now).unwrap());
        assert!(codes::authorization(&cut, now).is_err());
    });
}

/// The arguments and the answer of the JSON interface are the caller's: they are made before
/// the watch and kept past it.
fn call(operation: &str, arguments: &Value) -> Value {
    serde_json::from_str(&openkeri::api::call(operation, &arguments.to_string())).unwrap()
}

/// Calls each operation on arguments made before, and keeps the answers until after.
#[track_caller]
fn interface(secrets: &[Secret], operations: &[(&str, Value)]) {
    let texts: Vec<(&str, String)> = operations
        .iter()
        .map(|(name, args)| (*name, args.to_string()))
        .collect();
    let mut answers: Vec<String> = Vec::with_capacity(texts.len());
    leaves_none(secrets, || {
        for (operation, arguments) in &texts {
            answers.push(openkeri::api::call(operation, arguments));
        }
    });
    for ((operation, _), answer) in texts.iter().zip(&answers) {
        assert!(answer.contains(r#""ok":true"#), "{operation}: {answer}");
    }
}

#[test]
fn the_json_interface_without_a_party() {
    let salt = text_of("0A", "interface");
    let code = "aGVsbG8tdGhpcy1pcy1vb";
    let recovery = cesr::b64_encode(&bytes::<32>("interface recovery"));
    let from_salt = call("keep.key", &json!({ "salt": salt, "tier": "test" }));
    let seed = from_salt["seed"].as_str().unwrap();
    let from_code = call(
        "keep.passcode",
        &json!({ "passcode": code, "tier": "test" }),
    );
    let derived = call("keep.derive", &json!({ "secret": recovery }));
    // An HPKE cipher of the salt, to the X25519 key that goes with the seed.
    let x25519 = call("hpke.key", &json!({ "seed": seed }));
    let sealed = call(
        "hpke.seal",
        &json!({ "public": x25519["public"], "plain": salt, "aad": "a" }),
    );
    let wanted = [
        primitive("X25519 private key", x25519["private"].as_str().unwrap()),
        primitive("salt", &salt),
        secret("passcode", &[code.as_bytes()]),
        secret(
            "recovery code",
            &[recovery.as_bytes(), &bytes::<32>("interface recovery")],
        ),
        primitive("seed", seed),
        primitive("passcode's seed", from_code["seed"].as_str().unwrap()),
        primitive("derived seed", derived["seed"].as_str().unwrap()),
    ];
    interface(
        &wanted,
        &[
            ("keep.key", json!({ "salt": salt, "tier": "test" })),
            ("keep.passcode", json!({ "passcode": code, "tier": "test" })),
            ("keep.derive", json!({ "secret": recovery })),
            ("recovery.key", json!({ "secret": recovery })),
            ("key", json!({ "seed": seed })),
            ("sign", json!({ "seed": seed, "text": "message" })),
            (
                "salt.nonce",
                json!({ "salt": salt, "path": "0", "tier": "test" }),
            ),
            (
                "cipher.encrypt",
                json!({ "key": from_salt["key"], "secret": salt }),
            ),
            ("hpke.key", json!({ "seed": seed })),
            (
                "hpke.seal",
                json!({ "public": x25519["public"], "plain": salt }),
            ),
            (
                "hpke.open",
                json!({ "cipher": sealed["cipher"], "private": x25519["private"], "aad": "a" }),
            ),
        ],
    );
}

#[test]
fn the_json_interface_with_a_party() {
    let salt = text_of("0A", "party");
    let own = text_of("0A", "party's key salt");
    let sealed = text_of("0A", "sealed to the party");
    let aeid = text_of("A", "party aeid");
    let sequence = Sequence::new(&salt, "0", Tier::Test).unwrap();
    let made = sequence.key(0, 0, true).unwrap();
    let key = made.signer.public_key();
    let wanted = [
        primitive("salt", &salt),
        primitive("key salt", &own),
        primitive("sealed salt", &sealed),
        primitive("aeid seed", &aeid),
        primitive("signing seed", &made.seed),
    ];
    let opened = call("party.open", &json!({ "changes": true }));
    let party = opened["party"].as_u64().unwrap();
    let cipher = call("cipher.encrypt", &json!({ "key": key, "secret": sealed }))["cipher"].clone();
    // Held in the clear, as a test or a throwaway store holds them, and then protected.
    interface(
        &wanted,
        &[
            (
                "party.keeper",
                json!({ "party": party, "salt": salt, "tier": "test" }),
            ),
            ("party.keeper.incept", json!({ "party": party })),
            (
                "party.keeper.incept",
                json!({ "party": party, "key_salt": own, "stem": "own" }),
            ),
            (
                "party.keeper.sign",
                json!({ "party": party, "pre": key, "text": "message" }),
            ),
            (
                "party.keeper.decrypt",
                json!({ "party": party, "pre": key, "cipher": cipher }),
            ),
            ("party.changes", json!({ "party": party })),
            ("party.export", json!({ "party": party })),
        ],
    );
    let records = call("party.export", &json!({ "party": party }))["records"].clone();
    interface(
        &wanted,
        &[
            ("party.open", json!({ "records": records })),
            (
                "party.keeper.protect",
                json!({ "party": party, "keeper_seed": aeid }),
            ),
            ("party.changes", json!({ "party": party })),
            ("party.close", json!({ "party": party })),
        ],
    );
}

/// The two calls above agree with the crate, so what was looked for is what was used.
#[test]
fn the_secrets_looked_for_are_the_ones_used() {
    let salt = text_of("0A", "interface");
    let made = Sequence::new(&salt, "", Tier::Test).unwrap();
    let answer = call("keep.key", &json!({ "salt": salt, "tier": "test" }));
    assert_eq!(answer["seed"], *made.key(0, 0, true).unwrap().seed);
    assert_eq!(salt::raw(&salt).unwrap().len(), 16);
}

/// Every type that owns a secret wipes it when it is dropped. This does not build where one
/// does not say so.
#[test]
fn every_type_that_owns_a_secret_is_wiped() {
    fn wiped<T: zeroize::ZeroizeOnDrop>() {}
    wiped::<Signer>();
    wiped::<keep::Made>();
    wiped::<Sequence>();
    wiped::<Derived>();
    wiped::<Keeper>();
    wiped::<openkeri::wipe::Json>();
    // What the functions that give a secret give it in.
    let _: fn() -> openkeri::Result<zeroize::Zeroizing<String>> = keep::new_salt;
}

/// Whether text has six characters in a row of a secret.
fn shows(text: &str, secret: &str) -> bool {
    secret
        .as_bytes()
        .windows(6)
        .any(|part| text.contains(std::str::from_utf8(part).unwrap()))
}

#[test]
fn debug_shows_no_secret() {
    let salt = text_of("0A", "debug");
    let raw = bytes::<16>("debug");
    let mut keeper = Keeper::new(Some(&salt), Tier::Test).unwrap();
    let made = keeper
        .incept(&Terms {
            salt: Some(&salt),
            ..Terms::default()
        })
        .unwrap();
    let record = keeper.record(&made.keys[0]).unwrap();
    let mut store = Memory::new();
    let change = openkeri::store::Change::put("t", b"k".to_vec(), salt.clone().into_bytes());
    store.apply(std::slice::from_ref(&change)).unwrap();
    let request = openkeri::http::Request {
        method: "POST".into(),
        path: "/aids".into(),
        headers: vec![("Authorization".into(), "123456#now".into())],
        body: salt.clone().into_bytes(),
    };
    let terms = Terms {
        salt: Some(&salt),
        ..Terms::default()
    };
    let shown = [
        format!("{:?}", cesr::Primitive::new("0A", &raw)),
        format!("{record:?}"),
        format!("{terms:?}"),
        format!("{change:?}"),
        format!("{store:?}"),
        format!("{request:?}"),
        format!("{:?}", openkeri::wipe::Json(json!({ "salt": salt }))),
    ];
    let numbers = format!("{raw:?}");
    let numbers = numbers.trim_matches(['[', ']']);
    let bytes_of_text = format!("{:?}", salt.as_bytes());
    let bytes_of_text = bytes_of_text.trim_matches(['[', ']']);
    for (at, text) in shown.iter().enumerate() {
        assert!(!shows(text, &salt), "the text of form {at}");
        assert!(!text.contains(numbers), "the bytes of form {at}");
        assert!(
            !text.contains(bytes_of_text),
            "the text's bytes of form {at}"
        );
        assert!(!text.contains("123456"), "the code of form {at}");
    }
    // What is public is still shown.
    let key = cesr::Primitive::new("B", &raw);
    assert!(format!("{key:?}").contains(numbers));
}

/// A secret that is refused is not quoted in the reason.
#[test]
fn no_refusal_quotes_a_secret() {
    let seed = text_of("A", "refused");
    let salt = text_of("0A", "refused");
    let passcode = "k7Qx2mVb9Tz4LwP1sRd8Y";
    let mut refusals = Vec::new();
    // Each secret as it may be mistyped: cut, run on, with a character that is not Base64, with
    // the code of something else, and with none.
    for whole in [&seed, &salt] {
        for bad in [
            whole[..whole.len() - 1].to_string(),
            format!("{whole}AAAA"),
            format!("{}!{}", &whole[..10], &whole[11..]),
            format!("E{}", &whole[1..]),
            format!("-{}", &whole[1..]),
            format!("9{}", &whole[1..]),
            whole[2..].to_string(),
        ] {
            refusals.extend(cesr::decode(&bad).err());
            refusals.extend(cesr::decode_as("A", &bad).err());
            refusals.extend(Signer::from_qb64(&bad, true).err());
            refusals.extend(salt::raw(&bad).err());
            refusals.extend(Algorithm::of_key(&bad).err());
            refusals.extend(cipher::private_from_seed(&bad).err());
            refusals.extend(cipher::public_from_signing_key(&bad).err());
            refusals.extend(cipher::decrypt(&bad, &bad).err());
            refusals.extend(codes::base32_decode(&bad).err());
            refusals.extend(Keeper::new(Some(&bad), Tier::Test).err());
            refusals.extend(cipher::encrypt_secret(&text_of("B", "k"), &bad, &[7; 32]).err());
            refusals.extend(codes::authorization(&bad, "2026-01-01T00:00:00+00:00").err());
            for (operation, name) in [
                ("key", "seed"),
                ("sign", "seed"),
                ("keep.key", "salt"),
                ("keep.derive", "secret"),
                ("recovery.key", "secret"),
                ("codes.authorization", "secret"),
                ("cipher.encrypt", "secret"),
                ("hpke.key", "seed"),
                ("hpke.open", "private"),
                ("registry.blind", "salt"),
            ] {
                let args = json!({
                    name: bad, "sn": 1, "text": "m", "dt": "2026-01-01T00:00:00+00:00",
                    "key": text_of("B", "k"), "stem": "s",
                });
                let answer: Value =
                    serde_json::from_str(&openkeri::api::call(operation, &args.to_string()))
                        .unwrap();
                if let Some(why) = answer["error"].as_str() {
                    refusals.push(openkeri::Error(why.into()));
                }
            }
            // JSON that is cut short, or holds a secret where another kind of value goes.
            for text in [
                format!("{{\"seed\": \"{bad}"),
                format!("\"{bad}\""),
                format!("{{\"seed\": {bad}}}"),
            ] {
                let answer: Value =
                    serde_json::from_str(&openkeri::api::call("key", &text)).unwrap();
                refusals.push(openkeri::Error(answer["error"].as_str().unwrap().into()));
            }
        }
    }
    refusals.extend(keep::passcode(&passcode.replace('m', "!"), Tier::Test).err());
    refusals.extend(keep::passcode(&passcode[..20], Tier::Test).err());
    assert!(refusals.len() > 100, "only {} refusals", refusals.len());
    let mut quoting: Vec<String> = refusals
        .iter()
        .filter(|e| [&*seed, &*salt, passcode].iter().any(|s| shows(&e.0, s)))
        .map(|e| e.0.chars().take(24).collect())
        .collect();
    quoting.sort();
    quoting.dedup();
    assert!(quoting.is_empty(), "refusals that quote one: {quoting:?}");
}
