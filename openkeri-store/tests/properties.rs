//! A key event log written to a file and opened again reaches the same key state as the log
//! that wrote it, whatever its events (proptest). Each case writes and syncs a file, which
//! takes up to a second, so `PROPTEST_CASES` is held to 500 here, and a plain `cargo test`
//! runs 32.

use openkeri::event::{incept, interact, rotate, Inception, Message, Rotation};
use openkeri::kel::{KeyState, Log};
use openkeri::keys::{key_digest, Signer};
use openkeri::store::Stored;
use openkeri::threshold::Threshold;
use openkeri_store::File;
use proptest::prelude::*;
use serde_json::json;

fn signer(seed: u8) -> Signer {
    Signer::from_seed(&[seed; 32], true)
}

/// An inception, then rotations (true) and interactions (false), each signed.
fn kel(steps: &[bool], base: u8) -> Vec<Message> {
    let key = |k: u8| signer(base.wrapping_add(k));
    let icp = incept(&Inception::single(
        &key(0).public_key(),
        &key_digest(&key(1).public_key()),
    ))
    .unwrap();
    let pre = icp.pre().to_string();
    let mut prior = icp.said().to_string();
    let mut out = vec![Message::new(
        icp.clone(),
        vec![key(0).sign_indexed(&icp.raw, 0)],
    )];
    let mut k = 0u8;
    for (sn, rotates) in steps.iter().enumerate() {
        let sn = sn as u128 + 1;
        let event = if *rotates {
            k += 1;
            rotate(&Rotation {
                pre: pre.clone(),
                sn,
                prior: prior.clone(),
                keys: vec![key(k).public_key()],
                threshold: Threshold::Simple(1),
                next: vec![key_digest(&key(k + 1).public_key())],
                next_threshold: Threshold::Simple(1),
                witness_threshold: 0,
                cuts: vec![],
                adds: vec![],
                data: vec![],
                delegated: false,
                config: vec![],
            })
        } else {
            interact(&pre, sn, &prior, vec![json!({ "n": sn.to_string() })])
        }
        .unwrap();
        prior = event.said().to_string();
        out.push(Message::new(
            event.clone(),
            vec![key(k).sign_indexed(&event.raw, 0)],
        ));
    }
    out
}

fn states(log: &Log) -> Vec<(String, Option<KeyState>)> {
    let mut out: Vec<_> = log
        .identifiers()
        .map(|p| (p.clone(), log.kel(p).and_then(|k| k.state().cloned())))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// `PROPTEST_CASES` where it is set, to at most 500; 32 in a plain `cargo test`.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .map_or(32, |n: u32| n.min(500))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn a_log_reopened_from_its_file_reaches_the_same_state(
        steps in proptest::collection::vec(any::<bool>(), 0..10),
        others in proptest::collection::vec(proptest::collection::vec(any::<bool>(), 0..4), 0..3),
        base in any::<u8>(),
    ) {
        let path = std::env::temp_dir().join(format!(
            "openkeri-store-property-{}-{:?}.redb",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
        let mut log = Log::new();
        for (n, s) in std::iter::once(&steps).chain(&others).enumerate() {
            for m in kel(s, base.wrapping_add(n as u8 * 50)) {
                let _ = log.process(m);
            }
        }
        let want = states(&log);
        drop(Stored::new(log, File::open(&path).unwrap()).unwrap());
        let reopened = Stored::open(File::open(&path).unwrap(), |s| Log::open(s)).unwrap();
        let got = states(&reopened);
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
        prop_assert_eq!(got, want);
    }
}
