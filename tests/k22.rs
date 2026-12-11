//! Roadmap row K22: keys from a passkey's secret with HKDF-SHA-256, the same keys a browser
//! makes with WebCrypto, and the exit rotation a recovery code signs.

use openkeri::api::call;
use openkeri::cesr;
use openkeri::event::{incept, Inception, Message};
use openkeri::keep::{self, Derived, PASSKEY_STEM, RECOVERY_STEM};
use openkeri::kel::{Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

/// The secret a passkey's PRF output stands in for: bytes `(i * 37 + 11) & 255`.
const SECRET: &str = "CzBVep_E6Q4zWH2ix-wRNluApcrvFDleg6jN8hc8YYY";
/// A recovery code: the bytes 100 to 131.
const RECOVERY: &str = "ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM";

fn ask(operation: &str, arguments: Value) -> Value {
    let answer: Value = serde_json::from_str(&call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

fn refusal(operation: &str, arguments: Value) -> String {
    let answer: Value = serde_json::from_str(&call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], false, "{operation} answered {answer}");
    answer["error"].as_str().unwrap().to_string()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn secret() -> Vec<u8> {
    (0..32u32).map(|i| ((i * 37 + 11) & 255) as u8).collect()
}

#[test]
fn hkdf_meets_rfc_5869() {
    // Test case 1 of RFC 5869, appendix A.
    let okm = keep::hkdf_sha256(
        &[0x0b; 22],
        &(0x00..=0x0c).collect::<Vec<u8>>(),
        &(0xf0..=0xf9).collect::<Vec<u8>>(),
        42,
    )
    .unwrap();
    assert_eq!(
        hex(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    // Test case 3: no salt and no info.
    let okm = keep::hkdf_sha256(&[0x0b; 22], &[], &[], 42).unwrap();
    assert_eq!(
        hex(&okm),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );
}

/// The seeds and public keys WebCrypto in Node 22.16 gives for the secret: HKDF-SHA-256 with an
/// empty salt and the path as the info, then the seed imported as an Ed25519 key.
#[test]
fn the_keys_are_those_webcrypto_makes() {
    let derived = Derived::new(&secret(), PASSKEY_STEM).unwrap();
    let recovery = Derived::new(&secret(), RECOVERY_STEM).unwrap();
    for (made, path, seed, public) in [
        (
            derived.key(0, 0, true).unwrap(),
            derived.path(0, 0),
            "949aedfff76e82b92a46fd78a877b0507e20d4dcb074920c3ba73a2ca29f90a1",
            "f2fc94642819aa92337bde6466cead6ae7841f5035f066c1333e83927fab924b",
        ),
        (
            derived.key(1, 0, true).unwrap(),
            derived.path(1, 0),
            "d3c9318cee21e696afdd169b7fb2830bf79be18c14cc634400a9569b6edff029",
            "1046d0584f4726a84101614a10311cfd0dfe19d33739ff465b72fe2e9d3d2a04",
        ),
        (
            recovery.key(0, 0, true).unwrap(),
            recovery.path(0, 0),
            "21e8762843784acac0223309fe6cd3abe8fc2aa22d58f0bcc077947691d55bc6",
            "0d13ffd0d3a0e1210d1e7de6f48634024d539c35af39fea28246f508e6315704",
        ),
    ] {
        assert_eq!(hex(&cesr::decode(&made.seed).unwrap().1), seed, "{path}");
        assert_eq!(
            hex(&cesr::decode(&made.signer.public_key()).unwrap().1),
            public,
            "{path}"
        );
    }
    assert_eq!(derived.path(16, 2), "keri-passkey-v1/16/2");
}

#[test]
fn a_short_secret_or_a_bad_stem_is_refused() {
    assert!(Derived::new(&[1; 31], PASSKEY_STEM).is_err());
    assert!(Derived::new(&[1; 32], "").is_err());
    assert!(Derived::new(&[1; 32], "a/b").is_err());
    let error = refusal("keep.derive", json!({ "secret": "AAAA" }));
    assert!(error.contains("32 bytes"), "{error}");
}

#[test]
fn the_interface_derives_the_same_keys_and_ignores_spaces() {
    let made = Derived::new(&secret(), PASSKEY_STEM)
        .unwrap()
        .key(1, 0, true)
        .unwrap();
    let spaced: String = SECRET
        .chars()
        .enumerate()
        .flat_map(|(i, c)| if i % 4 == 3 { vec![c, ' '] } else { vec![c] })
        .collect();
    let answer = ask("keep.derive", json!({ "secret": spaced, "ridx": 1 }));
    assert_eq!(s(&answer["seed"]), *made.seed);
    assert_eq!(s(&answer["key"]), made.signer.public_key());
    assert_eq!(s(&answer["digest"]), key_digest(&made.signer.public_key()));
    assert_eq!(answer["path"], "keri-passkey-v1/1/0");

    let recovery = ask("recovery.key", json!({ "secret": SECRET }));
    let key = Derived::new(&secret(), RECOVERY_STEM)
        .unwrap()
        .key(0, 0, true)
        .unwrap();
    assert_eq!(s(&recovery["key"]), key.signer.public_key());
    assert!(
        recovery.get("seed").is_none(),
        "a recovery key's seed is never given"
    );
}

#[test]
fn a_signature_names_its_place_in_the_prior_next_keys() {
    let made = Derived::new(&secret(), PASSKEY_STEM)
        .unwrap()
        .key(0, 0, true)
        .unwrap();
    let both = ask(
        "sign",
        json!({ "seed": *made.seed, "text": "x", "index": 0 }),
    );
    let other = ask(
        "sign",
        json!({ "seed": *made.seed, "text": "x", "index": 0, "ondex": 1 }),
    );
    let current = ask(
        "sign",
        json!({ "seed": *made.seed, "text": "x", "index": 0, "ondex": null }),
    );
    assert!(s(&both["signature"]).starts_with('A'));
    assert!(s(&other["signature"]).starts_with("2A"), "{other}");
    assert!(s(&current["signature"]).starts_with('B'), "{current}");
}

/// An identifier made from a passkey: its key at rotation 0, and two next keys, the passkey's
/// key at rotation 1 and the recovery key, either of which rotates it alone.
fn passkey_identifier() -> (Value, Value) {
    let key = ask("keep.derive", json!({ "secret": SECRET }));
    let next = ask("keep.derive", json!({ "secret": SECRET, "ridx": 1 }));
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let inception = ask(
        "incept",
        json!({ "keys": [key["key"]], "next": [next["digest"], recovery["digest"]], "next_threshold": 1 }),
    );
    let signature = ask(
        "sign",
        json!({ "seed": key["seed"], "text": inception["event"] }),
    );
    let message = ask(
        "message",
        json!({ "event": inception["event"], "signatures": [signature["signature"]] }),
    );
    (inception, message)
}

fn wallet() -> Signer {
    Signer::from_seed(&[42; 32], true)
}

#[test]
fn a_recovery_code_moves_the_identifier_to_a_new_wallet() {
    let (inception, message) = passkey_identifier();
    let wallet_next = key_digest(&wallet().public_key());
    let exit = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": message["message"], "next": [wallet_next] }),
    );
    assert_eq!(exit["outcome"], "accepted");
    assert_eq!(exit["place"], 1);
    assert_eq!(exit["sn"], 1);
    assert_eq!(exit["delegated"], false);

    // A validator that reads the whole log reaches the new state: the recovery key in use, and
    // the wallet's key the only one committed to.
    let stream = format!("{}{}", s(&message["message"]), s(&exit["message"]));
    let read = ask("verify", json!({ "messages": stream }));
    assert_eq!(read["refused"], json!([]));
    let identifier = &read["identifiers"][0];
    assert_eq!(identifier["pre"], inception["pre"]);
    assert_eq!(identifier["sn"], 1);
    assert_eq!(identifier["keys"], json!([exit["key"]]));

    // The wallet rotates at once, revealing its key, so the recovery code no longer signs.
    let rotation = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 2, "prior": exit["said"],
            "keys": [wallet().public_key()], "next": [key_digest(&Signer::from_seed(&[43; 32], true).public_key())],
        }),
    );
    let signature = wallet()
        .sign_indexed(s(&rotation["event"]).as_bytes(), 0)
        .encode()
        .unwrap();
    let wallets = ask(
        "message",
        json!({ "event": rotation["event"], "signatures": [signature] }),
    );
    let stream = format!("{stream}{}", s(&wallets["message"]));
    let read = ask("verify", json!({ "messages": stream }));
    assert_eq!(read["refused"], json!([]));
    assert_eq!(read["identifiers"][0]["sn"], 2);
    assert_eq!(
        read["identifiers"][0]["keys"],
        json!([wallet().public_key()])
    );
}

#[test]
fn the_passkey_alone_also_rotates() {
    // The other next key: the passkey's key at rotation 1, revealed at place 0.
    let (inception, message) = passkey_identifier();
    let next = ask("keep.derive", json!({ "secret": SECRET, "ridx": 1 }));
    let after = ask("keep.derive", json!({ "secret": SECRET, "ridx": 2 }));
    let rotation = ask(
        "rotate",
        json!({
            "pre": inception["pre"], "sn": 1, "prior": inception["said"],
            "keys": [next["key"]], "next": [after["digest"], ask("recovery.key", json!({ "secret": RECOVERY }))["digest"]],
        }),
    );
    let signature = ask(
        "sign",
        json!({ "seed": next["seed"], "text": rotation["event"] }),
    );
    let rotated = ask(
        "message",
        json!({ "event": rotation["event"], "signatures": [signature["signature"]] }),
    );
    let read = ask(
        "verify",
        json!({ "messages": format!("{}{}", s(&message["message"]), s(&rotated["message"])) }),
    );
    assert_eq!(read["refused"], json!([]));
    assert_eq!(read["identifiers"][0]["sn"], 1);
}

#[test]
fn a_code_the_identifier_did_not_commit_to_is_refused() {
    let (_, message) = passkey_identifier();
    let next = key_digest(&wallet().public_key());
    let error = refusal(
        "recovery.rotate",
        json!({ "secret": SECRET, "kel": message["message"], "next": [next] }),
    );
    assert!(error.contains("not one of the next keys"), "{error}");
    let error = refusal(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": message["message"], "next": [] }),
    );
    assert!(error.contains("'next' is empty"), "{error}");
}

#[test]
fn a_recovery_key_that_alone_does_not_meet_the_threshold_is_refused() {
    let key = ask("keep.derive", json!({ "secret": SECRET }));
    let next = ask("keep.derive", json!({ "secret": SECRET, "ridx": 1 }));
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let inception = ask(
        "incept",
        json!({ "keys": [key["key"]], "next": [next["digest"], recovery["digest"]], "next_threshold": 2 }),
    );
    let signature = ask(
        "sign",
        json!({ "seed": key["seed"], "text": inception["event"] }),
    );
    let message = ask(
        "message",
        json!({ "event": inception["event"], "signatures": [signature["signature"]] }),
    );
    let error = refusal(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": message["message"], "next": [key_digest(&wallet().public_key())] }),
    );
    assert!(error.contains("alone does not meet"), "{error}");
}

#[test]
fn an_identifier_with_a_witness_keeps_it_and_waits_for_its_receipt() {
    let key = Derived::new(&secret(), PASSKEY_STEM).unwrap();
    let signing = key.key(0, 0, true).unwrap();
    let next = key.key(1, 0, true).unwrap();
    let recovery = Derived::new(&secret(), RECOVERY_STEM)
        .unwrap()
        .key(0, 0, true)
        .unwrap();
    let witness = Signer::from_seed(&[77; 32], false);
    let event = incept(&Inception {
        keys: vec![signing.signer.public_key()],
        threshold: Threshold::Simple(1),
        next: vec![
            key_digest(&next.signer.public_key()),
            key_digest(&recovery.signer.public_key()),
        ],
        next_threshold: Threshold::Simple(1),
        witnesses: vec![witness.public_key()],
        witness_threshold: 1,
        ..Inception::single("", "")
    })
    .unwrap();
    let mut message = Message::new(
        event.clone(),
        vec![signing.signer.sign_indexed(&event.raw, 0)],
    );
    message.witness_signatures = vec![witness.sign_indexed(&event.raw, 0)];
    let mut log = Log::new();
    assert!(matches!(log.process(message).unwrap(), Outcome::Accepted));

    let state = log.kel(event.pre()).unwrap().state().unwrap().clone();
    let exit = keep::exit_rotation(
        &recovery,
        &state,
        vec![key_digest(&wallet().public_key())],
        Threshold::Simple(1),
        event.format(),
    )
    .unwrap();
    assert_eq!(exit.signatures[0].ondex, Some(1));
    assert!(matches!(
        log.receive(exit.clone(), Source::Remote).unwrap(),
        Outcome::Escrowed(_)
    ));

    let mut receipted = exit.clone();
    receipted.witness_signatures = vec![witness.sign_indexed(&exit.event.raw, 0)];
    log.receive(receipted, Source::Remote).unwrap();
    let state = log.kel(event.pre()).unwrap().state().unwrap().clone();
    assert_eq!(state.sn, 1);
    assert_eq!(state.witnesses, vec![witness.public_key()]);
    assert_eq!(state.witness_threshold, 1);
    assert_eq!(state.keys, vec![recovery.signer.public_key()]);
}

#[test]
fn the_interface_holds_an_exit_that_waits_for_its_witness() {
    let key = Derived::new(&secret(), PASSKEY_STEM).unwrap();
    let signing = key.key(0, 0, true).unwrap();
    let recovery = ask("recovery.key", json!({ "secret": RECOVERY }));
    let witness = Signer::from_seed(&[77; 32], false);
    let event = incept(&Inception {
        next: vec![
            key_digest(&key.key(1, 0, true).unwrap().signer.public_key()),
            s(&recovery["digest"]),
        ],
        witnesses: vec![witness.public_key()],
        witness_threshold: 1,
        ..Inception::single(&signing.signer.public_key(), "")
    })
    .unwrap();
    let mut message = Message::new(
        event.clone(),
        vec![signing.signer.sign_indexed(&event.raw, 0)],
    );
    message.witness_signatures = vec![witness.sign_indexed(&event.raw, 0)];
    let kel = String::from_utf8(message.encode_bytes().unwrap()).unwrap();
    let exit = ask(
        "recovery.rotate",
        json!({ "secret": RECOVERY, "kel": kel, "next": [key_digest(&wallet().public_key())] }),
    );
    assert_eq!(exit["outcome"], "escrowed");
    assert_eq!(exit["witnesses"], json!([witness.public_key()]));
    assert_eq!(exit["key"], recovery["key"]);
}
