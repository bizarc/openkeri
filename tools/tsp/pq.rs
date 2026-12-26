//! The other side of openkeri-tsp's exchange with `tsp_sdk` for the protocol's post-quantum
//! suite: ML-DSA-65 signatures and HPKE with the hybrid KEM MLKEM768-X25519.
//!
//! This file is not built in this repository. CI copies it into a checkout of `tsp_sdk` at a
//! pinned commit, as one of that crate's examples, and runs it there with that crate's own
//! lock file (`.github/workflows/ci.yml`, job `tsp`):
//!
//! ```text
//! cargo run --locked -p tsp_sdk --example openkeri_pq -- make THEIRS.json
//! cargo run --locked -p tsp_sdk --example openkeri_pq -- check OURS.json ANSWERS.json
//! ```
//!
//! Each side makes its own identifiers and gives the other only their long forms, so no
//! private key crosses. `make` writes the long forms of Quinn, whose keys are both
//! post-quantum, and of Tess, whose keys are Ed25519 and X25519. `check` reads what
//! openkeri-tsp made: the long forms of Rita (post-quantum) and Sam (Ed25519 and X25519),
//! and messages from them to Quinn and Tess. It stops unless `tsp_sdk` takes each as it
//! should, and writes messages back. Between a post-quantum party and the other kind, the
//! signature is of the sender's kind and the KEM of the receiver's.
//!
//! The keys are published test keys.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{json, Value};
use tsp_sdk::cesr::{CryptoType, SignatureType};
use tsp_sdk::definitions::{Payload, VidEncryptionKeyType, VidSignatureKeyType};
use tsp_sdk::vid::{OwnedVid, Vid};

fn seed(n: u8) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    seed[0] = 0xD0 | n;
    seed
}

/// `tsp_sdk`'s party with post-quantum keys.
fn quinn() -> OwnedVid {
    OwnedVid::new_did_peer_from_seed_with_key_types(
        "tsp://".parse().unwrap(),
        seed(1),
        VidSignatureKeyType::MlDsa65,
        VidEncryptionKeyType::MlKem768X25519,
    )
}

/// `tsp_sdk`'s party with Ed25519 and X25519 keys.
fn tess() -> OwnedVid {
    OwnedVid::new_did_peer_from_seed("tsp://".parse().unwrap(), seed(2))
}

fn long(vid: &OwnedVid) -> String {
    tsp_sdk::vid::introduction_identifier(vid.vid())
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(value: &Value) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(value.as_str().expect("Base64 text")).expect("Base64")
}

fn make(path: &str) {
    let file = json!({"quinn": long(&quinn()), "tess": long(&tess())});
    std::fs::write(path, serde_json::to_string_pretty(&file).unwrap()).expect("the file written");
    println!("tsp_sdk wrote {path}: two long forms");
}

fn check(path: &str, answers: &str) {
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("the file")).expect("JSON");
    let resolved = |name: &str| -> Vid {
        tsp_sdk::vid::verify_vid_offline(file[name].as_str().expect("a long form"))
            .unwrap_or_else(|e| panic!("tsp_sdk does not resolve openkeri's {name}: {e}"))
    };
    let (rita, sam) = (resolved("rita"), resolved("sam"));
    let (quinn, tess) = (quinn(), tess());

    let messages = file["messages"].as_array().expect("messages");
    assert!(messages.len() >= 4, "the file has {} messages", messages.len());
    for entry in messages {
        let (from, to) = (entry["from"].as_str().unwrap(), entry["to"].as_str().unwrap());
        let how = entry["how"].as_str().unwrap();
        let sender = match from {
            "rita" => &rita,
            "sam" => &sam,
            other => panic!("no party {other}"),
        };
        let receiver = match to {
            "quinn" => &quinn,
            "tess" => &tess,
            other => panic!("no party {other}"),
        };
        let body = unb64(&entry["body"]);
        let mut message = unb64(&entry["message"]);
        match how {
            "hpke" => {
                let (payload, crypto, signature) =
                    tsp_sdk::crypto::open(receiver, sender, &mut message).unwrap_or_else(|e| {
                        panic!("tsp_sdk does not open the message from {from} to {to}: {e}")
                    });
                let Payload::Content(read) = payload else {
                    panic!("the message from {from} to {to} is not an application message");
                };
                assert_eq!(&read[..], &body[..], "{from} to {to}");
                assert!(matches!(crypto, CryptoType::HpkeBase), "{from} to {to}");
                // The signature is of the sender's kind.
                let post_quantum = matches!(signature, SignatureType::MlDsa65);
                assert_eq!(post_quantum, from == "rita", "{from} to {to}");
            }
            "signed" => {
                let (read, _kind) = tsp_sdk::crypto::verify(sender, &mut message)
                    .unwrap_or_else(|e| panic!("tsp_sdk does not verify {from}'s message: {e}"));
                assert_eq!(&read[..], &body[..], "{from}, signed");
            }
            other => panic!("the file has a message of a kind this check does not know: {other}"),
        }
        println!(
            "tsp_sdk read openkeri's message from {from} to {to}: {how}, {} bytes",
            body.len()
        );
    }

    let sealed = |from: &OwnedVid, to: &Vid, n: u8, body: &[u8]| {
        tsp_sdk::crypto::seal_reproducibly(
            from,
            to,
            Payload::Content(body),
            None,
            CryptoType::HpkeBase,
            [n; 32],
            None,
        )
        .expect("a sealed message")
    };
    let entry = |from: &str, to: &str, how: &str, body: &[u8], message: &[u8]| {
        json!({"from": from, "to": to, "how": how, "body": b64(body), "message": b64(message)})
    };
    let bodies: [&[u8]; 4] = [
        b"tsp_sdk to openkeri, both post-quantum",
        b"tsp_sdk to openkeri, signed with ML-DSA-65",
        b"tsp_sdk to openkeri, an ML-DSA-65 signature and an X25519 key",
        b"tsp_sdk to openkeri, an Ed25519 signature and the hybrid KEM",
    ];
    let signed = tsp_sdk::crypto::sign(&quinn, Some(&rita), bodies[1]).expect("a signed message");
    let answered = json!({"messages": [
        entry("quinn", "rita", "hpke", bodies[0], &sealed(&quinn, &rita, 1, bodies[0])),
        entry("quinn", "rita", "signed", bodies[1], &signed),
        entry("quinn", "sam", "hpke", bodies[2], &sealed(&quinn, &sam, 2, bodies[2])),
        entry("tess", "rita", "hpke", bodies[3], &sealed(&tess, &rita, 3, bodies[3])),
    ]});
    std::fs::write(answers, serde_json::to_string_pretty(&answered).unwrap())
        .expect("the answers written");
    println!("tsp_sdk read {path}: {} messages, and wrote {answers}: 4", messages.len());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[1..] {
        ["make", path] => make(path),
        ["check", ours, answers] => check(ours, answers),
        _ => {
            eprintln!("usage: openkeri_pq make THEIRS | check OURS ANSWERS");
            std::process::exit(2);
        }
    }
}
