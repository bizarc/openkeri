//! Test plan item 6.1, the same keys everywhere: the vectors in `tests/data/same-keys/` that
//! WebAssembly in Node and WebCrypto in browsers are held to (`tools/same-keys/`). This test
//! makes every vector again from its inputs, through the JSON interface the WebAssembly
//! exports and through `keep` directly, and fails on any difference from the file.
//!
//! The vectors at the medium and high cost tiers take minutes in a debug build; they are
//! `#[ignore]`d here and run in release:
//!
//! ```sh
//! cargo test --release --test same_keys -- --include-ignored
//! ```
//!
//! To write the file again, set `SAME_KEYS_WRITE=1` on that command.

use openkeri::api::call;
use openkeri::cesr;
use openkeri::keep::{Derived, Sequence, PASSKEY_STEM, RECOVERY_STEM};
use openkeri::keys::key_digest;
use openkeri::salt::{self, Tier};
use serde_json::{json, Value};

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/same-keys/vectors.json"
);

/// The tiers whose Argon2id takes minutes in a debug build.
const COSTLY: [&str; 2] = ["med", "high"];

fn ask(operation: &str, arguments: &str) -> Value {
    let answer: Value = serde_json::from_str(&call(operation, arguments)).unwrap();
    assert_eq!(answer["ok"], true, "{operation} {arguments}: {answer}");
    answer
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn raw(primitive: &str) -> String {
    hex(&cesr::decode(primitive).unwrap().1)
}

/// `length` bytes, byte `i` being `(i * step + start) & 255`.
fn pattern(length: usize, step: usize, start: usize) -> Vec<u8> {
    (0..length)
        .map(|i| ((i * step + start) & 255) as u8)
        .collect()
}

/// How a secret or a recovery code is written: the interface leaves out every character that
/// is white space in Unicode (`char::is_whitespace`), so each form gives the same bytes.
#[derive(Clone, Copy)]
enum Form {
    /// URL-safe Base64 with no padding.
    Plain,
    /// In groups of four, as the recovery page shows a code.
    Groups,
    /// Over lines, with a tab first and CR LF last.
    Lines,
    /// Spaces outside ASCII: no-break space, next line and ideographic space.
    Unicode,
}

fn written(bytes: &[u8], form: Form) -> String {
    let text = cesr::b64_encode(bytes);
    let chunks = |size: usize, between: &str| {
        text.as_bytes()
            .chunks(size)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(between)
    };
    match form {
        Form::Plain => text.clone(),
        Form::Groups => chunks(4, " "),
        Form::Lines => format!("\t{}\r\n", chunks(16, "\n")),
        Form::Unicode => {
            let mut out = String::new();
            for (i, c) in text.chars().enumerate() {
                if i > 0 && i % 4 == 0 {
                    out.push(['\u{a0}', '\u{85}', '\u{3000}'][(i / 4) % 3]);
                }
                out.push(c);
            }
            out
        }
    }
}

/// keripy's test salt, the bytes of `0123456789abcdef`.
const KERIPY_SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";

fn salt_vectors(costly: bool) -> Vec<Value> {
    let other = cesr::encode(salt::SALT, &pattern(16, 29, 200)).unwrap();
    let max = u64::MAX;
    let cases: Vec<(&str, &str, &str, &str, u64, u64, bool)> = vec![
        ("test tier, first key", KERIPY_SALT, "", "test", 0, 0, true),
        (
            "test tier, first next key",
            KERIPY_SALT,
            "",
            "test",
            1,
            1,
            true,
        ),
        (
            "test tier, not transferable",
            KERIPY_SALT,
            "",
            "test",
            0,
            0,
            false,
        ),
        (
            "test tier, a stem",
            KERIPY_SALT,
            "keri-salt",
            "test",
            0,
            0,
            true,
        ),
        (
            "test tier, hex places",
            &other,
            "0",
            "test",
            255,
            4096,
            true,
        ),
        (
            "test tier, the largest places",
            &other,
            "",
            "test",
            max,
            max,
            true,
        ),
        ("low tier, first key", KERIPY_SALT, "", "low", 0, 0, true),
        ("low tier, first next key", &other, "0", "low", 1, 1, true),
        ("medium tier", KERIPY_SALT, "", "med", 0, 0, true),
        ("high tier", KERIPY_SALT, "", "high", 0, 0, true),
    ];
    cases
        .into_iter()
        .filter(|c| costly || !COSTLY.contains(&c.3))
        .map(|(name, salt, stem, tier, ridx, kidx, transferable)| {
            let arguments = json!({
                "salt": salt, "stem": stem, "tier": tier,
                "ridx": ridx, "kidx": kidx, "transferable": transferable,
            });
            let answer = ask("keep.key", &arguments.to_string());
            let seed = answer["seed"].as_str().unwrap();
            let key = answer["key"].as_str().unwrap();
            // The same key from `keep` directly.
            let tier_of = match tier {
                "test" => Tier::Test,
                "low" => Tier::Low,
                "med" => Tier::Medium,
                _ => Tier::High,
            };
            let made = Sequence::new(salt, stem, tier_of)
                .unwrap()
                .key(ridx.into(), kidx.into(), transferable)
                .unwrap();
            assert_eq!(*made.seed, seed, "{name}");
            assert_eq!(made.signer.public_key(), key, "{name}");
            json!({
                "name": name,
                "salt": salt,
                "stem": stem,
                "tier": tier,
                "ridx": ridx.to_string(),
                "kidx": kidx.to_string(),
                "transferable": transferable,
                "path": answer["path"],
                "seed_hex": raw(seed),
                "seed": seed,
                "public_hex": raw(key),
                "key": key,
                "digest": key_digest(key),
            })
        })
        .collect()
}

fn passcode_vectors() -> Vec<Value> {
    [
        ("21 characters, test tier", "0123456789abcdefghijk", "test"),
        (
            "longer than 21 characters, low tier",
            "MyPasscodeARealSecret-_xyz",
            "low",
        ),
    ]
    .into_iter()
    .map(|(name, passcode, tier)| {
        let answer = ask(
            "keep.passcode",
            &json!({ "passcode": passcode, "tier": tier }).to_string(),
        );
        let seed = answer["seed"].as_str().unwrap();
        let key = answer["key"].as_str().unwrap();
        json!({
            "name": name,
            "passcode": passcode,
            "tier": tier,
            "seed_hex": raw(seed),
            "seed": seed,
            "public_hex": raw(key),
            "key": key,
        })
    })
    .collect()
}

/// The secret a passkey's PRF output stands in for in `tests/k22.rs`.
fn k22_secret() -> Vec<u8> {
    pattern(32, 37, 11)
}

/// The recovery code of `tests/k22.rs`: the bytes 100 to 131.
fn k22_code() -> Vec<u8> {
    pattern(32, 1, 100)
}

/// One passkey vector's inputs: the secret, how it is written, the stem, and the place.
struct Passkey {
    name: &'static str,
    bytes: Vec<u8>,
    form: Form,
    stem: &'static str,
    ridx: u64,
    kidx: u64,
}

fn passkey(name: &'static str, bytes: Vec<u8>, ridx: u64, kidx: u64) -> Passkey {
    Passkey {
        name,
        bytes,
        form: Form::Plain,
        stem: PASSKEY_STEM,
        ridx,
        kidx,
    }
}

fn passkey_vectors() -> Vec<Value> {
    let max = u64::MAX;
    let safe = (1u64 << 53) - 1;
    let cases = vec![
        passkey("32 bytes, first key", k22_secret(), 0, 0),
        passkey("32 bytes, first next key", k22_secret(), 1, 0),
        passkey("32 bytes, second key of a rotation", k22_secret(), 0, 1),
        passkey("32 bytes, rotation 16, place 2", k22_secret(), 16, 2),
        passkey("32 bytes, large places", k22_secret(), 255, 65_535),
        passkey(
            "32 bytes, largest exact number in JavaScript",
            k22_secret(),
            safe,
            safe,
        ),
        passkey("32 bytes, the largest places", k22_secret(), max, max),
        passkey("32 zero bytes", vec![0; 32], 0, 0),
        passkey("32 bytes of 255", vec![255; 32], 0, 0),
        passkey("33 bytes", pattern(33, 7, 3), 0, 0),
        passkey(
            "64 bytes, the size of an HMAC block",
            pattern(64, 13, 5),
            2,
            0,
        ),
        passkey(
            "65 bytes, longer than an HMAC block",
            pattern(65, 13, 5),
            2,
            0,
        ),
        passkey("128 bytes", pattern(128, 101, 17), 1, 3),
        passkey("1024 bytes", pattern(1024, 251, 9), 0, 0),
        Passkey {
            form: Form::Groups,
            ..passkey("in groups of four", k22_secret(), 1, 0)
        },
        Passkey {
            form: Form::Lines,
            ..passkey("over lines", pattern(64, 13, 5), 0, 0)
        },
        Passkey {
            form: Form::Unicode,
            ..passkey("spaces outside ASCII", k22_secret(), 0, 0)
        },
        Passkey {
            stem: RECOVERY_STEM,
            ..passkey("the recovery stem", k22_secret(), 0, 0)
        },
        Passkey {
            stem: "clé-ключ-鍵",
            ..passkey("a stem outside ASCII", k22_secret(), 3, 1)
        },
    ];
    cases
        .into_iter()
        .map(|case| {
            let Passkey {
                name,
                bytes,
                form,
                stem,
                ridx,
                kidx,
            } = case;
            let secret = written(&bytes, form);
            let mut arguments = json!({ "secret": secret, "ridx": ridx, "kidx": kidx });
            if stem != PASSKEY_STEM {
                arguments["stem"] = json!(stem);
            }
            let answer = ask("keep.derive", &arguments.to_string());
            let seed = answer["seed"].as_str().unwrap();
            let key = answer["key"].as_str().unwrap();
            let made = Derived::new(&bytes, stem)
                .unwrap()
                .key(ridx.into(), kidx.into(), true)
                .unwrap();
            assert_eq!(*made.seed, seed, "{name}");
            assert_eq!(made.signer.public_key(), key, "{name}");
            assert_eq!(answer["digest"], key_digest(key), "{name}");
            json!({
                "name": name,
                "secret": secret,
                "secret_hex": hex(&bytes),
                "stem": stem,
                "ridx": ridx.to_string(),
                "kidx": kidx.to_string(),
                "path": answer["path"],
                "seed_hex": raw(seed),
                "seed": seed,
                "public_hex": raw(key),
                "key": key,
                "digest": answer["digest"],
            })
        })
        .collect()
}

fn recovery_vectors() -> Vec<Value> {
    let cases: Vec<(&str, Vec<u8>, Form)> = vec![
        ("32 bytes", k22_code(), Form::Plain),
        (
            "32 bytes in groups of four, as the page shows it",
            k22_code(),
            Form::Groups,
        ),
        ("32 bytes over lines", k22_code(), Form::Lines),
        (
            "32 bytes with spaces outside ASCII",
            k22_code(),
            Form::Unicode,
        ),
        ("32 zero bytes", vec![0; 32], Form::Plain),
        ("48 bytes", pattern(48, 59, 1), Form::Groups),
        ("1024 bytes", pattern(1024, 97, 31), Form::Plain),
    ];
    cases
        .into_iter()
        .map(|(name, bytes, form)| {
            let code = written(&bytes, form);
            let answer = ask("recovery.key", &json!({ "secret": code }).to_string());
            let key = answer["key"].as_str().unwrap();
            assert!(answer.get("seed").is_none(), "{name}");
            // The seed, which the interface never gives, from `keep` directly.
            let made = Derived::new(&bytes, RECOVERY_STEM)
                .unwrap()
                .key(0, 0, true)
                .unwrap();
            assert_eq!(made.signer.public_key(), key, "{name}");
            assert_eq!(answer["digest"], key_digest(key), "{name}");
            json!({
                "name": name,
                "code": code,
                "secret_hex": hex(&bytes),
                "path": format!("{RECOVERY_STEM}/0/0"),
                "seed_hex": raw(&made.seed),
                "public_hex": raw(key),
                "key": key,
                "digest": answer["digest"],
            })
        })
        .collect()
}

/// An identifier made from a passkey: its key at rotation 0, and two next keys with a next
/// threshold of 1, the passkey's key at rotation 1 and the recovery key.
fn inception_vectors() -> Vec<Value> {
    let cases: Vec<(&str, String, String)> = vec![
        (
            "the secret and code of tests/k22.rs",
            written(&k22_secret(), Form::Plain),
            written(&k22_code(), Form::Plain),
        ),
        (
            "a 64-byte secret, and a code in groups of four",
            written(&pattern(64, 13, 5), Form::Plain),
            written(&pattern(32, 3, 77), Form::Groups),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, secret, code)| {
            let key = ask("keep.derive", &json!({ "secret": secret }).to_string());
            let next = ask(
                "keep.derive",
                &json!({ "secret": secret, "ridx": 1 }).to_string(),
            );
            let recovery = ask("recovery.key", &json!({ "secret": code }).to_string());
            let keys = json!([key["key"]]);
            let digests = json!([next["digest"], recovery["digest"]]);
            let inception = ask(
                "incept",
                &json!({ "keys": keys, "next": digests, "next_threshold": 1 }).to_string(),
            );
            json!({
                "name": name,
                "secret": secret,
                "code": code,
                "keys": keys,
                "next": digests,
                "next_threshold": 1,
                "pre": inception["pre"],
                "said": inception["said"],
                "event": inception["event"],
            })
        })
        .collect()
}

fn vectors(costly: bool) -> Value {
    json!({
        "about": "Test plan item 6.1: the keys this crate makes, which WebAssembly in Node and WebCrypto in browsers must make too. Made by tests/same_keys.rs; see README.md beside this file.",
        "salt": salt_vectors(costly),
        "passcode": passcode_vectors(),
        "passkey": passkey_vectors(),
        "recovery": recovery_vectors(),
        "inception": inception_vectors(),
    })
}

fn stored() -> Value {
    let text = std::fs::read_to_string(FILE).expect("the vector file is checked in");
    serde_json::from_str(&text).unwrap()
}

/// Each vector made matches the one stored under its kind and name, and no stored vector of
/// those kinds is left unmade.
fn compare(made: &Value, stored: &Value, skip_costly: bool) {
    for (kind, list) in made.as_object().unwrap() {
        let Some(list) = list.as_array() else {
            continue;
        };
        let held: Vec<&Value> = stored[kind]
            .as_array()
            .unwrap_or_else(|| panic!("the file holds no '{kind}' vectors"))
            .iter()
            .filter(|v| !(skip_costly && COSTLY.contains(&v["tier"].as_str().unwrap_or(""))))
            .collect();
        assert_eq!(list.len(), held.len(), "the number of '{kind}' vectors");
        for (vector, held) in list.iter().zip(held) {
            assert_eq!(vector, held, "{kind}: {}", vector["name"]);
        }
    }
}

#[test]
fn the_vectors_are_what_the_crate_makes() {
    compare(&vectors(false), &stored(), true);
}

#[test]
#[ignore = "Argon2id at the medium and high tiers: run in release"]
fn every_vector_is_what_the_crate_makes() {
    let made = vectors(true);
    if std::env::var_os("SAME_KEYS_WRITE").is_some() {
        let text = serde_json::to_string_pretty(&made).unwrap() + "\n";
        std::fs::create_dir_all(std::path::Path::new(FILE).parent().unwrap()).unwrap();
        std::fs::write(FILE, text).unwrap();
    }
    compare(&made, &stored(), false);
}

/// The vectors cover what the plan asks: every cost tier, the places at 0 and at the largest
/// number the interface takes, secrets from 32 bytes to 1024, and each written form of a code.
#[test]
fn the_vectors_cover_the_edges() {
    let file = stored();
    let tiers: Vec<&str> = file["salt"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["tier"].as_str().unwrap())
        .collect();
    for tier in ["test", "low", "med", "high"] {
        assert!(tiers.contains(&tier), "no vector at the {tier} tier");
    }
    let passkey = file["passkey"].as_array().unwrap();
    let max = u64::MAX.to_string();
    assert!(passkey.iter().any(|v| v["ridx"] == "0" && v["kidx"] == "0"));
    assert!(passkey.iter().any(|v| v["ridx"] == max && v["kidx"] == max));
    let lengths: Vec<usize> = passkey
        .iter()
        .map(|v| v["secret_hex"].as_str().unwrap().len() / 2)
        .collect();
    assert_eq!(lengths.iter().min(), Some(&32));
    assert_eq!(lengths.iter().max(), Some(&1024));
    let codes: Vec<&str> = file["recovery"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["code"].as_str().unwrap())
        .collect();
    assert!(codes.iter().any(|c| c.contains(' ')));
    assert!(codes.iter().any(|c| c.contains('\n')));
    assert!(codes.iter().any(|c| c.contains('\u{3000}')));
}

/// A code is case-sensitive Base64: another case of a letter gives other bytes, so another key,
/// and padding or the standard alphabet's `+` and `/` are refused, as is a code under 32 bytes.
/// A platform that reads codes must differ or refuse in the same way.
#[test]
fn a_code_in_another_case_or_alphabet_is_another_code() {
    let code = written(&k22_code(), Form::Plain);
    assert!(code.starts_with('Z') && code.contains('-'), "{code}");
    let key = ask("recovery.key", &json!({ "secret": code }).to_string());
    let lower = ask(
        "recovery.key",
        &json!({ "secret": format!("z{}", &code[1..]) }).to_string(),
    );
    assert_ne!(key["key"], lower["key"]);
    for refused in [
        format!("{code}="),
        code.replace('-', "+"),
        written(&[7; 31], Form::Groups),
    ] {
        let answer: Value = serde_json::from_str(&call(
            "recovery.key",
            &json!({ "secret": refused }).to_string(),
        ))
        .unwrap();
        assert_eq!(answer["ok"], false, "{refused}: {answer}");
    }
}
