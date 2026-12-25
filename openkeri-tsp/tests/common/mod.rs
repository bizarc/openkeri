//! Parties for the tests, and a message built by hand so that one part of it can be wrong.
#![allow(dead_code)]

use openkeri::cesr::{self, Indexed};
use openkeri::cipher;
use openkeri::keys::Signer;
use openkeri_tsp::{peer, Keys, Receiver, Sender};

pub struct Party {
    pub keys: Keys,
    pub signer: Signer,
    pub private: String,
}

/// A `did:peer:4` whose two keys come from one seed.
pub fn party(n: u8) -> Party {
    let signer = Signer::from_seed(&[n; 32], true);
    let seed = cesr::encode("A", &[n; 32]).unwrap();
    let encryption = cipher::public_from_signing_key(&signer.public_key()).unwrap();
    let long = peer::long_form(&signer.public_key(), &encryption, "tsp://").unwrap();
    Party {
        keys: peer::resolve(&long).unwrap(),
        signer,
        private: cipher::private_from_seed(&seed).unwrap().to_string(),
    }
}

impl Party {
    pub fn receiver(&self) -> Receiver<'_> {
        Receiver {
            keys: &self.keys,
            private: &self.private,
        }
    }
}

/// A sender that signs with its one key. The caller owns the list of signers.
pub fn sender<'a>(party: &'a Party, signers: &'a [(u32, &'a Signer)]) -> Sender<'a> {
    Sender {
        keys: &party.keys,
        signers,
    }
}

/// A variable-size primitive of the `B` family.
pub fn bytes(raw: &[u8]) -> String {
    cesr::Primitive::variable('B', raw).unwrap().text().unwrap()
}

pub fn group(letter: char, inner: &str) -> String {
    assert_eq!(inner.len() % 4, 0, "{inner}");
    format!("{}{inner}", cesr::counter(letter, inner.len() / 4).unwrap())
}

/// The version and the two identifiers.
pub fn head(sender: &str, receiver: &str) -> String {
    let receiver = if receiver.is_empty() {
        "4BAA".to_string()
    } else {
        bytes(receiver.as_bytes())
    };
    format!("YTSP-BAA{}{receiver}", bytes(sender.as_bytes()))
}

/// An application payload: the sender field as given, no padding, the body.
pub fn payload(sender_field: &str, body: &[u8]) -> String {
    group(
        'Z',
        &format!("XSCS{sender_field}4BAA{}", group('A', &bytes(body))),
    )
}

/// One signature over `framed`, as the key at `index`.
pub fn signature(framed: &str, signer: &Signer, index: u32) -> String {
    Indexed {
        code: "B".into(),
        index,
        ondex: None,
        raw: signer.sign(&cesr::to_binary(framed).unwrap()),
    }
    .text()
    .unwrap()
}

/// `content` in its frame, signed by `signer` as key 0: a whole message in text.
pub fn signed(content: &str, signer: &Signer) -> String {
    let framed = group('E', content);
    let attached = group('C', &group('K', &signature(&framed, signer, 0)));
    format!("{framed}{attached}")
}

/// `payload` sealed with HPKE to `to`, under the head it will travel with.
pub fn hpke(head: &str, payload: &str, to: &Party) -> String {
    cipher::encrypt_hpke(
        to.keys.encryption.as_ref().unwrap(),
        b"YTSP-",
        &cesr::to_binary(head).unwrap(),
        &cesr::to_binary(payload).unwrap(),
        &[7; 32],
    )
    .unwrap()
}

/// `payload` in a sealed box to `to`.
pub fn sealed_box(payload: &str, to: &Party) -> String {
    cipher::encrypt(
        'C',
        to.keys.encryption.as_ref().unwrap(),
        &cesr::to_binary(payload).unwrap(),
        &[8; 32],
    )
    .unwrap()
}
