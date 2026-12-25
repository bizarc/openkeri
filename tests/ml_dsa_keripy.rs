//! The ML-DSA-65 experiment against keripy: each side writes a file of the same shape, and each
//! checks the other's (`tools/ml-dsa/keripy_exchange.py`, which says what a file holds). keripy
//! is its development branch at the commit `tools/ml-dsa/requirements.in` names, since no
//! release of keripy has the codes. Both tests are ignored unless asked for: the `unstable` job
//! in CI runs them with keripy between them, and names the two files in the environment.
#![cfg(all(openkeri_unstable, feature = "ml-dsa"))]

use openkeri::cesr::{self, Indexed, IndexedSignature};
use openkeri::event::{incept, rotate, Inception, Message, Rotation};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{self, key_digest, Algorithm, Signer};
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"openkeri and keripy sign the same bytes with ML-DSA-65";
const INDICES: [(u32, Option<u32>, &str); 5] = [
    (0, Some(0), "0G"),
    (3, Some(5), "0G"),
    (1, None, "0H"),
    (64, Some(64), "3G"),
    (70, None, "3H"),
];

fn seed(n: usize) -> [u8; 32] {
    [41 + n as u8; 32]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn lattice(n: usize, transferable: bool) -> Signer {
    Signer::new(Algorithm::MlDsa65, &seed(n), transferable).unwrap()
}

/// The log: an inception on two ML-DSA-65 keys with a threshold of two, and a rotation to an
/// ML-DSA-65 key and an Ed25519 key.
fn log() -> (String, Vec<String>) {
    let first = [lattice(0, true), lattice(1, true)];
    let second = [lattice(2, true), Signer::from_seed(&seed(3), true)];
    let third = lattice(4, true);

    let mut terms = Inception::single(&first[0].public_key(), &key_digest(&second[0].public_key()));
    terms.keys.push(first[1].public_key());
    terms.threshold = Threshold::Simple(2);
    terms.next.push(key_digest(&second[1].public_key()));
    terms.next_threshold = Threshold::Simple(2);
    terms.self_addressing = true;
    let icp = incept(&terms).unwrap();
    let rot = rotate(&Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: second.iter().map(Signer::public_key).collect(),
        threshold: Threshold::Simple(2),
        next: vec![key_digest(&third.public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let text = |event: &openkeri::event::Event, by: &[Signer]| {
        let signatures = by
            .iter()
            .enumerate()
            .map(|(i, key)| key.sign_indexed(&event.raw, i as u32))
            .collect();
        Message::new(event.clone(), signatures).encode().unwrap()
    };
    (
        icp.pre().to_string(),
        vec![text(&icp, &first), text(&rot, &second)],
    )
}

/// This crate's file, for keripy to check.
#[test]
#[ignore = "run with keripy: the `unstable` job in CI"]
fn this_crate_writes_its_file_for_keripy() {
    let path = std::env::var("OPENKERI_ML_DSA_OURS").expect("OPENKERI_ML_DSA_OURS names the file");
    let signer = lattice(0, true);
    let raw = signer.sign(MESSAGE);
    let indexed: Vec<Value> = INDICES
        .iter()
        .map(|&(index, ondex, code)| {
            let text = IndexedSignature {
                index,
                ondex,
                raw: raw.clone(),
                algorithm: Algorithm::MlDsa65,
            }
            .encode()
            .unwrap();
            assert!(text.starts_with(code));
            json!({ "index": index, "ondex": ondex, "text": text })
        })
        .collect();
    let (pre, log) = log();
    let ours = json!({
        "seeds": (0..5).map(|n| hex(&seed(n))).collect::<Vec<_>>(),
        "message": hex(MESSAGE),
        "key": signer.public_key(),
        "fixed": lattice(0, false).public_key(),
        "seed": cesr::encode("2AAC", &seed(0)).unwrap(),
        "signature": signer.sign_qb64(MESSAGE),
        "indexed": indexed,
        "pre": pre,
        "log": log,
    });
    std::fs::write(&path, serde_json::to_string_pretty(&ours).unwrap()).unwrap();
    println!("this crate wrote {path}");
}

/// keripy's file: its key and its seed primitive are this crate's for the same seed, its
/// signatures verify and read back with the indices keripy gave them, and this crate's
/// validator accepts its log.
#[test]
#[ignore = "run with keripy: the `unstable` job in CI"]
fn this_crate_reads_keripys_file() {
    let path =
        std::env::var("OPENKERI_ML_DSA_KERIPYS").expect("OPENKERI_ML_DSA_KERIPYS names the file");
    let theirs: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let text = |name: &str| theirs[name].as_str().unwrap().to_string();

    let seeds: Vec<String> = (0..5).map(|n| hex(&seed(n))).collect();
    assert_eq!(theirs["seeds"], json!(seeds));
    assert_eq!(text("message"), hex(MESSAGE));

    let signer = lattice(0, true);
    assert_eq!(text("key"), signer.public_key());
    assert_eq!(text("fixed"), lattice(0, false).public_key());
    assert_eq!(text("seed"), cesr::encode("2AAC", &seed(0)).unwrap());
    assert_eq!(
        Signer::from_qb64(&text("seed"), true).unwrap().public_key(),
        text("key")
    );

    let key = text("key");
    assert_eq!(Algorithm::of_key(&key).unwrap(), (Algorithm::MlDsa65, true));
    let (code, raw) = {
        let signature = text("signature");
        let (code, raw) = cesr::decode(&signature).unwrap();
        (code.to_string(), raw)
    };
    assert_eq!(code, "1AAV");
    assert!(keys::verify(&key, MESSAGE, &raw).unwrap());
    assert!(!keys::verify(&key, b"other bytes", &raw).unwrap());
    // Whether keripy's signature is this crate's byte for byte says whether keripy signs
    // deterministically; either way it verifies.
    println!(
        "keripy's signature is {} this crate's",
        if raw == signer.sign(MESSAGE) {
            "the same as"
        } else {
            "not"
        }
    );

    let entries = theirs["indexed"].as_array().unwrap();
    assert_eq!(entries.len(), INDICES.len());
    for (entry, (index, ondex, code)) in entries.iter().zip(INDICES) {
        assert_eq!(entry["index"], json!(index));
        assert_eq!(entry["ondex"], json!(ondex));
        let text = entry["text"].as_str().unwrap();
        let (read, used) = IndexedSignature::parse(text).unwrap();
        assert_eq!(used, text.len());
        assert_eq!((read.index, read.ondex), (index, ondex));
        assert_eq!(read.algorithm, Algorithm::MlDsa65);
        assert!(keys::verify(&key, MESSAGE, &read.raw).unwrap());
        // Under keripy's code, this crate writes the same text around the same signature.
        let (indexed, _) = Indexed::parse_text(text).unwrap();
        assert_eq!(indexed.text().unwrap(), text);
        // keripy's code is this crate's, except where the two indices differ: there keripy
        // takes the long code and this crate the short one, which holds both.
        if ondex.is_some_and(|o| o != index) {
            assert_eq!(indexed.code, "3G", "{index} {ondex:?}");
            assert!(read.encode().unwrap().starts_with(code));
        } else {
            assert_eq!(indexed.code, code, "{index} {ondex:?}");
            assert_eq!(read.encode().unwrap(), text);
        }
    }

    let mut validator = Log::new();
    let events = theirs["log"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(
            validator.process_stream(event.as_str().unwrap()).unwrap(),
            vec![Outcome::Accepted]
        );
    }
    // keripy's log is of the same keys as this crate's, so the identifier is the same where
    // the two write the same inception.
    println!(
        "keripy's identifier is {}; this crate's for the same keys is {}",
        text("pre"),
        log().0
    );
    println!("this crate read {path}");
}
