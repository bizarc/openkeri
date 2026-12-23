//! The Merkle tree behind a Merkle tree root seal: the tree of RFC 6962 and
//! RFC 9162 with the crate's digests, inclusion proofs, the seals that
//! anchor a root, and the three places a root stands in for a list: the
//! aggregate of a bulk-issued set, the aggregate section of a credential,
//! and one seal for many registry events.

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::bulk;
use openkeri::cesr;
use openkeri::digest;
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::merkle::{self, Proof};
use openkeri::registry::{self, Blinded};
use openkeri::said::Kind;
use openkeri::salt::{self, Tier};
use openkeri::seal::Seal;
use serde_json::{json, Value};

const DT: &str = "2026-12-06T10:00:00.000000+00:00";
const SALT: &[u8] = b"acdcspecworkexam";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The leaves and roots of the Certificate Transparency reference test data: the root of the
/// first `n` leaves, for `n` from one to eight, with SHA-256.
const LEAVES: [&str; 8] = [
    "",
    "00",
    "10",
    "2021",
    "3031",
    "40414243",
    "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
];
const ROOTS: [&str; 8] = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

#[cfg(feature = "sha2")]
#[test]
fn the_tree_gives_the_roots_of_certificate_transparency() {
    let leaves: Vec<Vec<u8>> = LEAVES.iter().map(|leaf| unhex(leaf)).collect();
    for n in 1..=8 {
        let root = merkle::root("I", &leaves[..n]).unwrap();
        assert_eq!(
            root,
            cesr::encode("I", &unhex(ROOTS[n - 1])).unwrap(),
            "{n}"
        );
        // Every leaf's proof gives that root; the path is as long as the tree is deep.
        for k in 0..n {
            let proof = merkle::proof("I", &leaves[..n], k).unwrap();
            assert_eq!(proof.root("I", &leaves[k]).unwrap(), root, "{k} of {n}");
            assert!(proof.holds(&root, &leaves[k]));
            assert!(proof.path.len() <= 3);
        }
    }
    // The audit path of leaf 0 in the tree of eight: the next leaf's hash, then the two
    // subtrees beside it, as RFC 9162 section 2.1.5 lays them out.
    let proof = merkle::proof("I", &leaves, 0).unwrap();
    assert_eq!(
        proof.path,
        [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ]
        .map(|hex| cesr::encode("I", &unhex(hex)).unwrap())
    );
}

#[test]
fn a_proof_shows_one_leaf_and_nothing_else_passes() {
    let leaves: Vec<String> = (0u8..11).map(|n| cesr::digest(&[n])).collect();
    for code in digest::CODES {
        let Ok(root) = merkle::root(code, &leaves) else {
            continue; // the algorithm is not in this build
        };
        assert_eq!(digest::code_of(&root), Some(code));
        for k in 0..leaves.len() {
            let proof = merkle::proof(code, &leaves, k).unwrap();
            assert!(proof.holds(&root, leaves[k].as_bytes()), "{code} {k}");
            assert_eq!(proof.root_of(&leaves[k]).unwrap(), root);
            assert_eq!(Proof::read(&proof.to_json()).unwrap(), proof);
        }
    }
    let root = merkle::root("E", &leaves).unwrap();
    let proof = merkle::proof("E", &leaves, 6).unwrap();
    assert_eq!(proof.to_json()["k"], "6");
    assert_eq!(proof.to_json()["n"], "b");

    // Another leaf, another place, another size, a path cut short or drawn out, and a path
    // entry changed all fail.
    assert!(!proof.holds(&root, leaves[5].as_bytes()));
    let moved = |index, size| Proof {
        index,
        size,
        ..proof.clone()
    };
    assert!(!moved(7, 11).holds(&root, leaves[6].as_bytes()));
    assert!(!moved(6, 7).holds(&root, leaves[6].as_bytes()));
    assert!(!moved(6, 3).holds(&root, leaves[6].as_bytes()));
    assert!(moved(11, 11).root("E", leaves[6].as_bytes()).is_err());
    let mut short = proof.clone();
    short.path.pop();
    assert!(short
        .root("E", leaves[6].as_bytes())
        .unwrap_err()
        .to_string()
        .contains("shorter"));
    let mut long = proof.clone();
    long.path.push(leaves[0].clone());
    assert!(long
        .root("E", leaves[6].as_bytes())
        .unwrap_err()
        .to_string()
        .contains("longer"));
    let mut changed = proof.clone();
    changed.path[0] = leaves[0].clone();
    assert!(!changed.holds(&root, leaves[6].as_bytes()));

    // A node does not stand in for a leaf: the two children of the root, taken as two leaves,
    // give another root.
    let (left, right) = (
        merkle::root("E", &leaves[..8]).unwrap(),
        merkle::root("E", &leaves[8..]).unwrap(),
    );
    assert_ne!(merkle::root("E", &[left, right]).unwrap(), root);
    // The order of the leaves counts, a tree has a leaf, and a tree of one leaf has an empty path.
    let mut swapped = leaves.clone();
    swapped.swap(0, 1);
    assert_ne!(merkle::root("E", &swapped).unwrap(), root);
    assert!(merkle::root("E", &leaves[..0]).is_err());
    assert!(merkle::proof("E", &leaves, 11).is_err());
    let one = merkle::proof("E", &leaves[..1], 0).unwrap();
    assert!(one.path.is_empty());
    assert_eq!(
        one.root_of(&leaves[0]).unwrap(),
        merkle::root("E", &leaves[..1]).unwrap()
    );
    // A proof's path holds digests of the tree's algorithm only.
    assert!(Proof::read(&json!({ "k": "0", "n": "2", "p": ["x"] })).is_err());
    assert!(Proof::read(&json!({ "k": "z", "n": "2", "p": [] })).is_err());
}

// ---- parties ----

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

struct Party {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
}

impl Party {
    fn new(key: u8, log: &mut Log) -> Self {
        let icp = incept(&Inception::single(
            &signer(key).public_key(),
            &key_digest(&signer(key + 1).public_key()),
        ))
        .unwrap();
        let party = Self {
            key,
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
        };
        party.accept(icp, log);
        party
    }

    fn accept(&self, event: Event, log: &mut Log) {
        let signature = signer(self.key).sign_indexed(&event.raw, 0);
        log.process(Message::new(event, vec![signature])).unwrap();
    }

    fn anchor(&mut self, seals: Vec<Value>, log: &mut Log) -> u128 {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        self.accept(ixn, log);
        self.sn
    }

    fn terms(&self) -> Terms {
        Terms {
            issuer: self.pre.clone(),
            schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
            dt: DT.into(),
            data: json!({ "name": "Sunspot College" })
                .as_object()
                .unwrap()
                .clone(),
            ..Terms::default()
        }
    }
}

#[test]
fn a_root_is_anchored_in_a_root_seal_or_a_typed_seal() {
    let mut log = Log::new();
    let mut issuer = Party::new(1, &mut log);
    let leaves: Vec<String> = (0u8..5).map(|n| cesr::digest(&[n])).collect();
    let root = merkle::root("E", &leaves).unwrap();
    let other = merkle::root("E", &leaves[..4]).unwrap();

    assert_eq!(
        merkle::seal(&root).unwrap().to_json(),
        json!({ "rd": root })
    );
    assert_eq!(merkle::TYPE, "YCTMTBAA");
    assert_eq!(
        merkle::typed_seal(&other).unwrap().to_json(),
        json!({ "t": "YCTMTBAA", "d": other })
    );
    assert_eq!(
        merkle::anchored(&log.kel(&issuer.pre).unwrap(), &root).unwrap(),
        None
    );

    // A digest seal of the root, and a typed seal of another construction, do not anchor it as
    // a tree of this kind.
    issuer.anchor(
        vec![
            Seal::digest(&root).unwrap().to_json(),
            Seal::typed("YCSMTCAA", &root).unwrap().to_json(),
        ],
        &mut log,
    );
    assert_eq!(
        merkle::anchored(&log.kel(&issuer.pre).unwrap(), &root).unwrap(),
        None
    );
    let at = issuer.anchor(vec![merkle::seal(&root).unwrap().to_json()], &mut log);
    let typed_at = issuer.anchor(
        vec![merkle::typed_seal(&other).unwrap().to_json()],
        &mut log,
    );
    let kel = log.kel(&issuer.pre).unwrap();
    assert_eq!(merkle::anchored(&kel, &root).unwrap(), Some(at));
    assert_eq!(merkle::anchored(&kel, &other).unwrap(), Some(typed_at));
}

#[test]
fn a_bulk_issued_set_under_a_root_is_proved_without_the_other_copies() {
    let mut log = Log::new();
    let mut states = registry::Registries::new();
    let mut issuer = Party::new(1, &mut log);
    let format = Format::v2(Kind::Json);
    let set = bulk::issue(&issuer.terms(), 12, SALT, Tier::Test, format).unwrap();
    let root = set.root().unwrap();
    assert_eq!(root, merkle::root("E", &set.blinded).unwrap());
    assert_ne!(root, set.aggregate);

    // The holder of copy 3 hands over its factor and four digests, not the eleven others.
    let proof = set.tree_proof(3).unwrap();
    assert_eq!(proof.inclusion.path.len(), 4);
    assert_eq!(proof.root_for(set.credentials[3].said()).unwrap(), root);
    assert!(set.tree_proof(12).is_err());
    let check = bulk::verify_in_tree;

    // Before the issuer seals the root, nothing shows the set was issued.
    assert!(check(&set.credentials[3], &proof, None, &log, &states).is_err());
    let at = issuer.anchor(vec![set.root_seal().unwrap().to_json()], &mut log);
    assert_eq!(set.root_seal().unwrap(), merkle::typed_seal(&root).unwrap());
    assert_eq!(
        check(&set.credentials[3], &proof, None, &log, &states).unwrap(),
        bulk::Anchor::Direct { anchored_at: at }
    );
    assert!(check(
        &set.credentials[3].compact().unwrap(),
        &proof,
        None,
        &log,
        &states
    )
    .is_ok());
    // Another copy with this proof, and a credential outside the set, fail.
    assert!(check(&set.credentials[4], &proof, None, &log, &states).is_err());
    let outside = credential_as(&issuer.terms(), format).unwrap();
    assert!(check(&outside, &proof, None, &log, &states).is_err());
    // The seal of the list's aggregate does not pass a list proof for the root, or the reverse.
    let list = set.proof(3).unwrap();
    assert!(bulk::verify(&set.credentials[3], &list, None, &log, &states).is_err());

    // Through a registry: a blinded update names the root in `td`.
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();
    issuer.anchor(vec![rip.anchor().unwrap()], &mut log);
    states.process(rip.clone(), &log).unwrap();
    let block = Blinded::new(
        &registry::blind(SALT, 1, Tier::Test).unwrap(),
        &root,
        "issued",
    )
    .unwrap();
    let bup = registry::blind_update(rip.said(), 1, rip.said(), DT, &block.d, format).unwrap();
    issuer.anchor(vec![bup.anchor().unwrap()], &mut log);
    states.process(bup, &log).unwrap();
    let rd = Some(rip.said());
    assert!(check(
        &set.credentials[7],
        &set.tree_proof(7).unwrap(),
        rd,
        &log,
        &states
    )
    .is_err());
    states.disclose(rip.said(), block).unwrap();
    let bulk::Anchor::Registry(standing) = check(
        &set.credentials[7],
        &set.tree_proof(7).unwrap(),
        rd,
        &log,
        &states,
    )
    .unwrap() else {
        panic!("the registry states the set");
    };
    assert_eq!(standing.state, "issued");
}

#[test]
fn an_aggregate_section_under_a_root_discloses_one_block_with_a_proof() {
    let mut log = Log::new();
    let issuer = Party::new(1, &mut log);
    let nonce = |n: u8| salt::nonce(SALT, &format!("{n}"), Tier::Test).unwrap();
    let blocks: Vec<Value> = [
        ("name", "Sunspot College"),
        ("city", "Penzance"),
        ("grade", "A"),
    ]
    .iter()
    .enumerate()
    .map(|(n, (label, value))| json!({ "d": "", "u": nonce(n as u8), *label: value }))
    .chain([json!({ "d": "", "u": nonce(9), "i": issuer.pre })])
    .collect();
    for kind in [Kind::Json, Kind::Cesr] {
        let terms = Terms {
            aggregate: Some(blocks.clone()),
            aggregate_tree: true,
            ..issuer.terms()
        };
        let made = credential_as(&terms, Format::v2(kind)).unwrap();
        let listed = credential_as(
            &Terms {
                aggregate_tree: false,
                ..terms.clone()
            },
            Format::v2(kind),
        )
        .unwrap();

        // The identifier is the root of the blocks' digests, not the digest of their list, and
        // the credential's own digest covers it.
        let saids: Vec<String> = made
            .aggregate()
            .unwrap()
            .iter()
            .map(|block| block["d"].as_str().unwrap().to_string())
            .collect();
        let root = merkle::root("E", &saids).unwrap();
        assert_eq!(made.aggregate_id(), Some(root.as_str()));
        assert!(made.aggregate_is_tree() && !listed.aggregate_is_tree());
        assert_ne!(made.said(), listed.said());
        assert!(listed.block_proof(1).is_err());
        assert_eq!(Credential::from_bytes(&made.raw).unwrap(), made);
        // The forms the list form has still hold: most compact, and blocks as digests.
        let compact = made.compact().unwrap();
        assert_eq!(compact.sad["A"], json!(root));
        assert_eq!(compact.said(), made.said());
        let selective = made.disclose(&["A", "A.2"]).unwrap();
        assert_eq!(selective.said(), made.said());
        assert_eq!(Credential::from_bytes(&selective.raw).unwrap(), selective);
        assert_eq!(
            selective.block_proof(2).unwrap(),
            made.block_proof(2).unwrap()
        );

        // The verifier holds the compact credential. One block and its proof show the block is
        // the credential's; the proof holds two digests and no other block's.
        let block = &made.aggregate().unwrap()[1];
        let proof = made.block_proof(1).unwrap();
        assert_eq!(proof.path.len(), 2);
        compact.holds_block(block, &proof).unwrap();
        // Another block with this proof, a block changed, and a block with no digest fail.
        assert!(compact
            .holds_block(&made.aggregate().unwrap()[2], &proof)
            .is_err());
        let mut changed = block.clone();
        changed["city"] = json!("Truro");
        assert!(compact.holds_block(&changed, &proof).is_err());
        assert!(compact
            .holds_block(&json!({ "city": "Penzance" }), &proof)
            .is_err());
        // A credential with the list form does not pass a block under a tree proof.
        assert!(listed
            .compact()
            .unwrap()
            .holds_block(&listed.aggregate().unwrap()[1], &proof)
            .is_err());
        // A list whose identifier is neither the root nor the list's digest is refused.
        let mut wrong: Value = serde_json::to_value(&made.sad).unwrap();
        wrong["A"][0] = json!(saids[0]);
        if kind == Kind::Json {
            assert!(Credential::parse(&serde_json::to_string(&wrong).unwrap()).is_err());
        }
    }
}

#[test]
fn one_root_seal_anchors_the_events_of_many_registries() {
    let mut log = Log::new();
    let mut states = registry::Registries::new();
    let mut issuer = Party::new(1, &mut log);
    let format = Format::v2(Kind::Json);

    // Five registries, one per credential of a set, incepted under one seal.
    let rips: Vec<_> = (0u8..5)
        .map(|n| {
            let nonce = salt::nonce(SALT, &format!("r{n}"), Tier::Test).unwrap();
            registry::incept(&issuer.pre, &nonce, DT, format).unwrap()
        })
        .collect();
    let leaves: Vec<String> = rips.iter().map(|rip| rip.said().to_string()).collect();
    let root = merkle::root("E", &leaves).unwrap();
    let proof = |k| merkle::proof("E", &leaves, k).unwrap();

    // Not anchored yet: refused. Without a proof the one seal says nothing of the event.
    assert!(states
        .process_in_tree(rips[2].clone(), &proof(2), &log)
        .unwrap_err()
        .to_string()
        .contains("anchors no Merkle root"));
    let at = issuer.anchor(vec![merkle::seal(&root).unwrap().to_json()], &mut log);
    assert_eq!(issuer.sn, at);
    assert!(states.process(rips[2].clone(), &log).is_err());
    states
        .process_in_tree(rips[2].clone(), &proof(2), &log)
        .unwrap();
    assert_eq!(
        states.registry(rips[2].said()).unwrap().unwrap().issuer,
        issuer.pre
    );
    // Another event's proof, and an event outside the tree, are refused.
    assert!(states
        .process_in_tree(rips[3].clone(), &proof(2), &log)
        .is_err());
    let outside = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcz", DT, format).unwrap();
    assert!(states.process_in_tree(outside, &proof(2), &log).is_err());

    // The next batch: an update of registry 2 and the inception of registry 4, under a typed
    // seal. The update still follows its registry's order.
    let credential = cesr::digest(b"a credential");
    let upd = registry::update(
        rips[2].said(),
        1,
        rips[2].said(),
        DT,
        &credential,
        "issued",
        format,
    )
    .unwrap();
    let batch = vec![upd.said().to_string(), leaves[4].clone()];
    let second = merkle::root("E", &batch).unwrap();
    issuer.anchor(
        vec![merkle::typed_seal(&second).unwrap().to_json()],
        &mut log,
    );
    let late = registry::update(
        rips[2].said(),
        2,
        upd.said(),
        DT,
        &credential,
        "revoked",
        format,
    )
    .unwrap();
    assert!(states
        .process_in_tree(late, &merkle::proof("E", &batch, 0).unwrap(), &log)
        .is_err());
    states
        .process_in_tree(upd, &merkle::proof("E", &batch, 0).unwrap(), &log)
        .unwrap();
    states
        .process_in_tree(
            rips[4].clone(),
            &merkle::proof("E", &batch, 1).unwrap(),
            &log,
        )
        .unwrap();
    let registry::State::Stated(standing) = states.state(rips[2].said(), &credential).unwrap()
    else {
        panic!("the registry states the credential");
    };
    assert_eq!(standing.state, "issued");

    // Stored and opened again, each event is taken in under its proof as before.
    use openkeri::store::{Memory, Stored};
    let (_, store) = Stored::new(states.clone(), Memory::new())
        .unwrap()
        .into_parts();
    let again = registry::Registries::open(&store, &log).unwrap();
    for rd in states.identifiers().map(Result::unwrap) {
        assert_eq!(
            format!("{:?}", again.registry(&rd).unwrap()),
            format!("{:?}", states.registry(&rd).unwrap())
        );
    }
    // Against a log that does not anchor the roots, the store does not open.
    assert!(registry::Registries::open(&store, &Log::new()).is_err());
}
