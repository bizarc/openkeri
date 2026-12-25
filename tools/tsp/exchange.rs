//! The other side of openkeri-tsp's exchange with `tsp_sdk`, the reference implementation of
//! the Trust Spanning Protocol (OpenWallet Foundation Labs).
//!
//! This file is not built in this repository. CI copies it into a checkout of `tsp_sdk` at a
//! pinned commit, as one of that crate's examples, and runs it there with that crate's own
//! lock file (`.github/workflows/ci.yml`, job `tsp`):
//!
//! ```text
//! cargo run --locked -p tsp_sdk --example openkeri_exchange -- make THEIRS.json
//! cargo run --locked -p tsp_sdk --example openkeri_exchange -- check OURS.json
//! ```
//!
//! `make` writes two `did:peer:4` identifiers with their private keys, and messages from the
//! first to the second, each made by `tsp_sdk`. `check` reads the messages openkeri-tsp made
//! from the second to the first, and stops unless `tsp_sdk` opens each to the bytes that went
//! in. The keys are published test keys.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{json, Value};
use tsp_sdk::cesr::CryptoType;
use tsp_sdk::definitions::Payload;
use tsp_sdk::vid::OwnedVid;

/// The two parties: the same on every run, since each is made from its seed.
fn party(n: u8) -> OwnedVid {
    let mut seed = [0_u8; 32];
    seed[0] = 0xB0 | n;
    OwnedVid::new_did_peer_from_seed("tsp://".parse().unwrap(), seed)
}

fn described(vid: &OwnedVid) -> Value {
    let mut value = serde_json::to_value(vid).expect("a party in JSON");
    value["idLongForm"] = json!(tsp_sdk::vid::introduction_identifier(vid.vid()));
    value
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn make(path: &str) {
    let (alice, bob) = (party(1), party(2));
    let sealed = |crypto: CryptoType, n: u8, body: &[u8]| {
        tsp_sdk::crypto::seal_reproducibly(
            &alice,
            &bob,
            Payload::Content(body),
            None,
            crypto,
            [n; 32],
            None,
        )
        .expect("a sealed message")
    };
    let bodies: [&[u8]; 4] = [
        b"tsp_sdk to openkeri under HPKE",
        b"tsp_sdk to openkeri in a sealed box",
        b"tsp_sdk to openkeri, signed only",
        b"",
    ];
    let messages = [
        ("hpke", sealed(CryptoType::HpkeBase, 1, bodies[0])),
        ("sealed box", sealed(CryptoType::SealedBox, 2, bodies[1])),
        (
            "signed",
            tsp_sdk::crypto::sign(&alice, Some(&bob), bodies[2]).expect("a signed message"),
        ),
        ("hpke", sealed(CryptoType::HpkeBase, 3, bodies[3])),
    ];
    let messages: Vec<Value> = messages
        .iter()
        .zip(bodies)
        .map(|((how, message), body)| json!({"how": how, "body": b64(body), "message": b64(message)}))
        .collect();
    let file = json!({
        "made_by": "tsp_sdk",
        "alice": described(&alice),
        "bob": described(&bob),
        "messages": messages,
    });
    std::fs::write(path, serde_json::to_string_pretty(&file).unwrap()).expect("the file written");
    println!("tsp_sdk wrote {path}: two identifiers and {} messages", messages.len());
}

fn check(path: &str) {
    let (alice, bob) = (party(1), party(2));
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("the file")).expect("JSON");
    let messages = file["messages"].as_array().expect("messages");
    assert!(messages.len() >= 5, "the file has {} messages", messages.len());
    for entry in messages {
        let how = entry["how"].as_str().expect("how");
        let body = Base64UrlUnpadded::decode_vec(entry["body"].as_str().unwrap()).unwrap();
        let mut message =
            Base64UrlUnpadded::decode_vec(entry["message"].as_str().unwrap()).unwrap();
        match how {
            "hpke" | "sealed box" => {
                // From Bob to Alice: Alice opens it, with Bob's keys to verify it.
                let (payload, crypto, _signature) =
                    tsp_sdk::crypto::open(&alice, &bob, &mut message)
                        .unwrap_or_else(|e| panic!("tsp_sdk does not open the {how} message: {e}"));
                let Payload::Content(read) = payload else {
                    panic!("the {how} message is not an application message to tsp_sdk");
                };
                assert_eq!(&read[..], &body[..], "{how}");
                let expected = if how == "hpke" {
                    matches!(crypto, CryptoType::HpkeBase)
                } else {
                    matches!(crypto, CryptoType::SealedBox)
                };
                assert!(expected, "tsp_sdk read another cipher than {how}");
            }
            "signed" | "signed, to no one" => {
                let (read, _kind) = tsp_sdk::crypto::verify(&bob, &mut message)
                    .unwrap_or_else(|e| panic!("tsp_sdk does not verify the {how} message: {e}"));
                assert_eq!(&read[..], &body[..], "{how}");
            }
            other => panic!("the file has a message of a kind this check does not know: {other}"),
        }
        println!("tsp_sdk read openkeri's message: {how}, {} bytes", body.len());
    }
    println!("tsp_sdk read {path}: {} messages", messages.len());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match (args.get(1).map(String::as_str), args.get(2)) {
        (Some("make"), Some(path)) => make(path),
        (Some("check"), Some(path)) => check(path),
        _ => {
            eprintln!("usage: openkeri_exchange make FILE | check FILE");
            std::process::exit(2);
        }
    }
}
