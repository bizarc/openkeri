//! The exchange with `tsp_sdk`, the protocol's reference implementation, both ways. The two
//! tests are ignored unless CI gives them their files: `tools/tsp/exchange.rs` is the other
//! side, built inside a checkout of `tsp_sdk` (the `tsp` job of `.github/workflows/ci.yml`).
//!
//! `tsp_sdk` writes its file first: two `did:peer:4` identifiers with their private keys, and
//! messages from the first to the second. This crate reads that file, and writes messages from
//! the second to the first for `tsp_sdk` to read.

use openkeri::cesr;
use openkeri::keys::Signer;
use openkeri_tsp::{peer, seal, sign, Keys, Message, Receiver, Sender, Suite};
use serde_json::{json, Value};

/// 32 bytes from unpadded Base64.
fn bytes32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    assert_eq!(text.len(), 43, "{text}");
    cesr::b64_decode(&format!("{text}A")).unwrap()[..32]
        .try_into()
        .unwrap()
}

/// Bytes of any length from unpadded Base64, and back.
fn unb64(text: &str) -> Vec<u8> {
    let fill = (4 - text.len() % 4) % 4;
    let mut bytes = cesr::b64_decode(&format!("{text}{}", "A".repeat(fill))).unwrap();
    bytes.truncate(bytes.len() - fill);
    bytes
}

fn b64(bytes: &[u8]) -> String {
    let fill = (3 - bytes.len() % 3) % 3;
    let text = cesr::b64_encode(&[bytes, &vec![0; fill]].concat());
    text[..text.len() - fill].to_string()
}

struct Party {
    keys: Keys,
    signer: Signer,
    private: String,
}

/// A party of `tsp_sdk`'s file, from its keys. The identifier this crate makes from the same
/// keys is the one `tsp_sdk` made.
fn party(described: &Value) -> Party {
    let signer = Signer::from_seed(&bytes32(&described["sigkey"]), true);
    let encryption = cesr::encode("C", &bytes32(&described["publicEnckey"])).unwrap();
    let theirs = described["idLongForm"].as_str().unwrap();
    let ours = peer::long_form(&signer.public_key(), &encryption, "tsp://").unwrap();
    assert_eq!(
        ours, theirs,
        "the same keys give the same did:peer:4 in both"
    );
    let keys = peer::resolve(theirs).unwrap();
    assert_eq!(keys.vid.as_str(), described["id"].as_str().unwrap());
    Party {
        keys,
        signer,
        private: cesr::encode("O", &bytes32(&described["enckey"])).unwrap(),
    }
}

fn theirs() -> Value {
    let path =
        std::env::var("OPENKERI_TSP_THEIRS").expect("OPENKERI_TSP_THEIRS names tsp_sdk's file");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
#[ignore = "needs the file tsp_sdk wrote: see the tsp job of ci.yml"]
fn this_crate_reads_tsp_sdks_file() {
    let file = theirs();
    assert_eq!(file["made_by"], "tsp_sdk");
    let (alice, bob) = (party(&file["alice"]), party(&file["bob"]));
    let messages = file["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 4);
    for entry in messages {
        let how = entry["how"].as_str().unwrap();
        let body = unb64(entry["body"].as_str().unwrap());
        let message = Message::parse(&unb64(entry["message"].as_str().unwrap())).unwrap();
        assert_eq!(message.sender(), &alice.keys.vid, "{how}");
        assert_eq!(message.receiver(), Some(&bob.keys.vid), "{how}");
        let suite = match how {
            "hpke" => Some(Suite::Hpke),
            "sealed box" => Some(Suite::SealedBox),
            "signed" => None,
            other => panic!("{other}"),
        };
        assert_eq!(message.suite(), suite, "{how}");
        let to = Receiver {
            keys: &bob.keys,
            private: &bob.private,
        };
        let payload = message.open(&alice.keys, Some(&to)).unwrap();
        assert_eq!(&payload.application().unwrap()[..], &body[..], "{how}");
        assert_eq!(payload.signed_by, [0]);
        // It is Alice's and no one else's.
        assert!(message.open(&bob.keys, Some(&to)).is_err(), "{how}");
        println!(
            "this crate read tsp_sdk's message: {how}, {} bytes",
            body.len()
        );
    }
}

#[test]
#[ignore = "needs the file tsp_sdk wrote, and writes one for it: see the tsp job of ci.yml"]
fn this_crate_writes_its_file_for_tsp_sdk() {
    let file = theirs();
    let (alice, bob) = (party(&file["alice"]), party(&file["bob"]));
    let signers = [(0, &bob.signer)];
    let sender = Sender {
        keys: &bob.keys,
        signers: &signers,
    };
    let sealed = |how: &str, suite: Suite, body: &[u8], pad: usize, n: u8| {
        let message = seal(&sender, &alice.keys, body, pad, suite, &[n; 32]).unwrap();
        json!({"how": how, "body": b64(body), "message": b64(&message)})
    };
    let signed = |how: &str, to: Option<&openkeri_tsp::Vid>, body: &[u8], pad: usize| {
        let message = sign(&sender, to, body, pad).unwrap();
        json!({"how": how, "body": b64(body), "message": b64(&message)})
    };
    let long = vec![0xa5u8; 20_000];
    let messages = vec![
        sealed("hpke", Suite::Hpke, b"openkeri to tsp_sdk under HPKE", 0, 1),
        sealed(
            "sealed box",
            Suite::SealedBox,
            b"openkeri to tsp_sdk in a sealed box",
            0,
            2,
        ),
        signed(
            "signed",
            Some(&alice.keys.vid),
            b"openkeri to tsp_sdk, signed only",
            0,
        ),
        signed("signed, to no one", None, b"openkeri to anyone", 0),
        // Padding of each length of lead bytes, which the receiver drops.
        sealed("hpke", Suite::Hpke, b"with a byte of padding", 1, 3),
        sealed(
            "sealed box",
            Suite::SealedBox,
            b"with two bytes of padding",
            2,
            4,
        ),
        signed(
            "signed",
            Some(&alice.keys.vid),
            b"with 300 bytes of padding",
            300,
        ),
        // No bytes at all, and enough for the long codes.
        sealed("hpke", Suite::Hpke, b"", 0, 5),
        sealed("hpke", Suite::Hpke, &long, 0, 6),
        signed("signed", Some(&alice.keys.vid), &long, 0),
    ];
    let count = messages.len();
    let ours = json!({"made_by": "openkeri-tsp", "messages": messages});
    let path =
        std::env::var("OPENKERI_TSP_OURS").expect("OPENKERI_TSP_OURS names the file to write");
    std::fs::write(&path, serde_json::to_string_pretty(&ours).unwrap()).unwrap();
    println!("this crate wrote {path}: {count} messages");
}
