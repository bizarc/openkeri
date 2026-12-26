//! The exchange with `tsp_sdk`, the protocol's reference implementation, for the
//! post-quantum suite (the module `pq`, an experiment), both ways. The tests are ignored
//! unless CI gives them their files: `tools/tsp/pq.rs` is the other side, built inside a
//! checkout of `tsp_sdk` (the `tsp` job of `.github/workflows/ci.yml`).
//!
//! Each side makes its own identifiers and gives the other their long forms. `tsp_sdk`
//! writes the long forms of Quinn (post-quantum keys) and Tess (Ed25519 and X25519). This
//! crate writes the long forms of Rita (post-quantum) and Sam (Ed25519 and X25519) with
//! messages from them, `tsp_sdk` reads those and writes messages back, and this crate reads
//! them. Between the two kinds of party, the signature is of the sender's kind and the KEM
//! of the receiver's.
#![cfg(all(openkeri_unstable, feature = "pq"))]

use openkeri::cesr;
use openkeri::cipher;
use openkeri::keys::{Algorithm, Signer};
use openkeri_tsp::{peer, pq, seal, sign, Keys, Message, Receiver, Sender, Suite};
use serde_json::{json, Value};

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
    long: String,
}

impl Party {
    fn receiver(&self) -> Receiver<'_> {
        Receiver {
            keys: &self.keys,
            private: &self.private,
        }
    }
}

/// This crate's party with post-quantum keys.
fn rita() -> Party {
    let signer = Signer::new(Algorithm::MlDsa65, &[0xC1; 32], true).unwrap();
    let private = pq::private_key(&[0xC1; 32]).unwrap().to_string();
    let encryption = pq::encryption_key_of(&private).unwrap();
    let long = peer::long_form(&signer.public_key(), &encryption, "tsp://").unwrap();
    Party {
        keys: peer::resolve(&long).unwrap(),
        signer,
        private,
        long,
    }
}

/// This crate's party with Ed25519 and X25519 keys.
fn sam() -> Party {
    let signer = Signer::from_seed(&[0xC2; 32], true);
    let seed = cesr::encode("A", &[0xC2; 32]).unwrap();
    let encryption = cipher::public_from_signing_key(&signer.public_key()).unwrap();
    let long = peer::long_form(&signer.public_key(), &encryption, "tsp://").unwrap();
    Party {
        keys: peer::resolve(&long).unwrap(),
        signer,
        private: cipher::private_from_seed(&seed).unwrap().to_string(),
        long,
    }
}

fn file(variable: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| panic!("{variable} names the file"))
}

fn read(variable: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(file(variable)).unwrap()).unwrap()
}

/// `tsp_sdk`'s two parties, from their long forms: the first with post-quantum keys, the
/// second without.
fn theirs() -> (Keys, Keys) {
    let theirs = read("OPENKERI_TSP_PQ_THEIRS");
    let quinn = peer::resolve(theirs["quinn"].as_str().unwrap()).unwrap();
    let tess = peer::resolve(theirs["tess"].as_str().unwrap()).unwrap();
    assert_eq!(
        Algorithm::of_key(&quinn.signing[0]).unwrap().0,
        Algorithm::MlDsa65
    );
    assert!(quinn.encryption.as_ref().unwrap().len() > 1600);
    assert_eq!(
        Algorithm::of_key(&tess.signing[0]).unwrap().0,
        Algorithm::Ed25519
    );
    assert!(tess.encryption.as_ref().unwrap().starts_with('C'));
    (quinn, tess)
}

#[test]
#[ignore = "needs the file tsp_sdk wrote: the tsp job in CI"]
fn this_crate_writes_its_post_quantum_messages() {
    let (quinn, tess) = theirs();
    let (rita, sam) = (rita(), sam());
    let sealed = |from: &Party, to: &Keys, n: u8, body: &[u8]| {
        let signers = [(0, &from.signer)];
        let sender = Sender {
            keys: &from.keys,
            signers: &signers,
        };
        seal(&sender, to, body, 0, Suite::Hpke, &[n; 32]).unwrap()
    };
    let entry = |from: &str, to: &str, how: &str, body: &[u8], message: &[u8]| json!({"from": from, "to": to, "how": how, "body": b64(body), "message": b64(message)});
    let bodies: [&[u8]; 5] = [
        b"openkeri to tsp_sdk, both post-quantum",
        b"openkeri to tsp_sdk, signed with ML-DSA-65",
        b"openkeri to tsp_sdk, an ML-DSA-65 signature and an X25519 key",
        b"openkeri to tsp_sdk, an Ed25519 signature and the hybrid KEM",
        b"",
    ];
    let signers = [(0, &rita.signer)];
    let signed = sign(
        &Sender {
            keys: &rita.keys,
            signers: &signers,
        },
        Some(&quinn.vid),
        bodies[1],
        0,
    )
    .unwrap();
    let ours = json!({
        "rita": rita.long,
        "sam": sam.long,
        "messages": [
            entry("rita", "quinn", "hpke", bodies[0], &sealed(&rita, &quinn, 1, bodies[0])),
            entry("rita", "quinn", "signed", bodies[1], &signed),
            entry("rita", "tess", "hpke", bodies[2], &sealed(&rita, &tess, 2, bodies[2])),
            entry("sam", "quinn", "hpke", bodies[3], &sealed(&sam, &quinn, 3, bodies[3])),
            entry("rita", "quinn", "hpke", bodies[4], &sealed(&rita, &quinn, 4, bodies[4])),
        ],
    });
    let path = file("OPENKERI_TSP_PQ_OURS");
    std::fs::write(&path, serde_json::to_string_pretty(&ours).unwrap()).unwrap();
    println!("openkeri-tsp wrote {path}: two long forms and 5 messages");
}

#[test]
#[ignore = "needs the answers tsp_sdk wrote: the tsp job in CI"]
fn this_crate_reads_tsp_sdks_post_quantum_answers() {
    let (quinn, tess) = theirs();
    let (rita, sam) = (rita(), sam());
    let answers = read("OPENKERI_TSP_PQ_ANSWERS");
    let messages = answers["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 4);
    for entry in messages {
        let (from, to) = (
            entry["from"].as_str().unwrap(),
            entry["to"].as_str().unwrap(),
        );
        let how = entry["how"].as_str().unwrap();
        let sender = match from {
            "quinn" => &quinn,
            "tess" => &tess,
            other => panic!("{other}"),
        };
        let receiver = match to {
            "rita" => &rita,
            "sam" => &sam,
            other => panic!("{other}"),
        };
        let body = unb64(entry["body"].as_str().unwrap());
        let bytes = unb64(entry["message"].as_str().unwrap());
        let message = Message::parse(&bytes).unwrap();
        assert_eq!(message.sender(), &sender.vid, "{from} to {to}");
        let opened = match how {
            "hpke" => {
                assert_eq!(message.suite(), Some(Suite::Hpke));
                // The signature is of the sender's kind: 3,312 bytes of ML-DSA-65 with its
                // code, or 66 of Ed25519 with its index, after the two count codes.
                let text = cesr::to_text(&bytes).unwrap();
                let signature = text.len().checked_sub(4416).map(|at| &text[at..]);
                let post_quantum = signature.is_some_and(|s| s.starts_with("1AAQ"));
                assert_eq!(post_quantum, from == "quinn", "{from} to {to}");
                message.open(sender, Some(&receiver.receiver())).unwrap()
            }
            "signed" => {
                assert_eq!(message.suite(), None);
                message.open(sender, None).unwrap()
            }
            other => panic!("{other}"),
        };
        assert_eq!(
            &opened.application().unwrap()[..],
            &body[..],
            "{from} to {to}"
        );
        assert_eq!(opened.signed_by, [0]);
        println!(
            "openkeri-tsp read tsp_sdk's message from {from} to {to}: {how}, {} bytes",
            body.len()
        );
    }
}
