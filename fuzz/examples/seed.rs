//! Writes each target's starting corpus into `fuzz/corpus/<target>/`: every string of the test
//! vectors in `tests/vectors/` (and the bytes of those that are hex), and the world's own
//! valid streams, credentials, requests and records. Run from `fuzz/`:
//!
//! ```text
//! cargo run --release --example seed
//! ```
//!
//! The corpora are not committed; this program is, so every run starts from the same seeds.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use openkeri::endpoint::Endpoints;
use openkeri::event::Message;
use openkeri_fuzz::targets::{
    self, encode_records, encode_request, the_world, FuzzRequest, OPERATIONS,
};
use openkeri_fuzz::world::{self, DT1};
use serde_json::{json, Value};

fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Value::Object(map) => map.values().for_each(|v| strings(v, out)),
        _ => {}
    }
}

fn hex(text: &str) -> Option<Vec<u8>> {
    if text.len() < 8
        || !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

struct Corpus {
    root: &'static str,
}

impl Corpus {
    fn put(&self, target: &str, seeds: impl IntoIterator<Item = Vec<u8>>) {
        let dir = Path::new(self.root).join(target);
        fs::create_dir_all(&dir).expect("the corpus folder");
        let unique: BTreeSet<Vec<u8>> = seeds.into_iter().filter(|s| !s.is_empty()).collect();
        for (n, seed) in unique.iter().enumerate() {
            fs::write(dir.join(format!("seed-{n:04}")), seed).expect("a seed file");
        }
        println!("{target}: {} seeds", unique.len());
    }
}

fn http_request(party: u8, method: u8, path: &str, body: &[u8], direct: bool) -> Vec<u8> {
    encode_request(&FuzzRequest {
        party,
        method,
        direct,
        path: path.into(),
        headers: vec![("Content-Type".into(), "application/cesr+json".into())],
        body: body.to_vec(),
    })
}

/// Seeds for the ML-DSA-65 experiment, in a build that has it: a key, a signature and indexed
/// signatures in text and in binary, and a seed with a message after it.
#[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
fn ml_dsa() -> Vec<Vec<u8>> {
    use openkeri::cesr;
    use openkeri::keys::{Algorithm, Signer};
    let signer = Signer::new(Algorithm::MlDsa65, &[1; 32], true).expect("a seed");
    let mut texts = vec![
        signer.public_key(),
        signer.sign_qb64(b"abc"),
        cesr::encode("2AAC", &[1; 32]).expect("a seed primitive"),
    ];
    for (index, ondex) in [(0, Some(0)), (1, None), (64, Some(64)), (70, None)] {
        let signature = cesr::IndexedSignature {
            ondex,
            ..signer.sign_indexed(b"abc", index)
        };
        texts.push(signature.encode().expect("an indexed signature writes"));
    }
    let mut seeds: Vec<Vec<u8>> = texts.iter().map(|t| t.as_bytes().to_vec()).collect();
    seeds.extend(texts.iter().filter_map(|t| cesr::to_binary(t).ok()));
    seeds.push(signer.sign(b"abc"));
    seeds.push([&[1u8; 32][..], b"abc"].concat());
    seeds
}

fn main() {
    let corpus = Corpus { root: "corpus" };
    let world = the_world();

    let mut vector_strings = Vec::new();
    for entry in fs::read_dir("../tests/vectors").expect("the test vectors") {
        let path = entry.expect("an entry").path();
        let text = fs::read_to_string(&path).expect("a vector file");
        let value: Value = serde_json::from_str(&text).expect("a vector file is JSON");
        strings(&value, &mut vector_strings);
    }
    let mut vectors: Vec<Vec<u8>> = vector_strings
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
    vectors.extend(vector_strings.iter().filter_map(|s| hex(s)));
    #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
    vectors.extend(ml_dsa());

    let kel = world.kel_stream();
    let replies = world.reply_stream();
    let mut tel = world.tel_stream();
    for t in &world.transactions {
        tel.extend(&t.raw);
    }
    let messages: Vec<Vec<u8>> = world
        .kel
        .iter()
        .chain(&world.replies)
        .map(|m| m.encode_bytes().expect("encode"))
        .collect();
    let bodies: Vec<Vec<u8>> = world
        .kel
        .iter()
        .chain(&world.replies)
        .map(|m| m.event.raw.clone())
        .chain(world.tel.iter().map(|e| e.raw.clone()))
        .chain(world.transactions.iter().map(|t| t.raw.clone()))
        .chain(world.credentials.iter().map(|c| c.raw.clone()))
        .collect();
    // The world's events in every other kind, and in version 2's CESR-native form.
    let mut recast = Vec::new();
    let mut native = Vec::new();
    for m in world.kel.iter().chain(&world.replies) {
        for (n, kind) in [
            openkeri::said::Kind::Json,
            openkeri::said::Kind::Cbor,
            openkeri::said::Kind::Mgpk,
        ]
        .into_iter()
        .enumerate()
        {
            if let Ok(e) = m.event.recast(kind) {
                let mut seed = vec![n as u8];
                seed.extend(&e.raw);
                recast.push(seed);
            }
        }
        if let Ok(e) = m
            .event
            .reformat(openkeri::event::Format::v2(openkeri::said::Kind::Cesr))
        {
            native.push(e.raw.clone());
            recast.push([&[3u8][..], &e.raw].concat());
        }
    }

    let mut all = vectors.clone();
    all.extend(messages.iter().cloned());
    all.push(kel.clone());
    all.push(replies.clone());

    corpus.put(
        "cesr_primitive",
        vectors.iter().cloned().chain(messages.iter().cloned()),
    );
    corpus.put("cesr_stream", all.iter().cloned().chain([tel.clone()]));
    corpus.put(
        "event_body",
        vectors
            .iter()
            .chain(&bodies)
            .map(|v| [&[0u8][..], v].concat())
            .chain(recast),
    );
    corpus.put(
        "cesr_native",
        native.into_iter().chain(vectors.iter().cloned()),
    );
    corpus.put("kel", all.iter().cloned());
    corpus.put(
        "tel",
        [tel.clone(), [kel.clone(), tel.clone()].concat()]
            .into_iter()
            .chain(vectors.iter().cloned()),
    );
    corpus.put(
        "acdc",
        world
            .credentials
            .iter()
            .map(|c| c.raw.clone())
            .chain(vectors.iter().cloned()),
    );
    corpus.put(
        "schema",
        fs::read("../openkeri-net/tests/data/schema.json")
            .into_iter()
            .chain(world.credentials.iter().map(|c| {
                let schema = json!({
                    "$id": "", "$schema": "http://json-schema.org/draft-07/schema#",
                    "type": "object", "properties": {"a": {"type": "object"}}
                });
                [schema.to_string().into_bytes(), vec![0], c.raw.clone()].concat()
            })),
    );
    // One call of each operation with the arguments of the interface's own tests.
    let api: Vec<Vec<u8>> = OPERATIONS
        .iter()
        .enumerate()
        .map(|(n, _)| {
            let args = json!({
                "seed": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "transferable": true,
                "messages": String::from_utf8_lossy(&kel),
                "data": {"d": "", "n": 1},
                "tier": "test",
                "salt": "0AAwMTIzNDU2Nzg5YWJjZGVm",
            });
            [vec![n as u8], args.to_string().into_bytes()].concat()
        })
        .collect();
    corpus.put("api_call", api);
    let pre = &world.a;
    let mut http = Vec::new();
    for party in 0..4u8 {
        http.push(http_request(party, 1, "/", &kel, false));
        http.push(http_request(party, 2, "/", &kel, false));
        http.push(http_request(party, 1, "/", &kel, true));
        http.push(http_request(
            party,
            0,
            &format!("/query?typ=kel&pre={pre}"),
            b"",
            false,
        ));
        http.push(http_request(
            party,
            0,
            &format!("/oobi/{pre}/witness"),
            b"",
            false,
        ));
        http.push(http_request(party, 1, "/receipts", &messages[0], false));
        http.push(http_request(
            party,
            0,
            &format!("/duplicity?pre={pre}"),
            b"",
            false,
        ));
    }
    corpus.put("http_party", http);
    let records = targets::world_records();
    corpus.put("store", [encode_records(&records)]);
    // A real redb file holding the world.
    let file = std::env::temp_dir().join("openkeri-fuzz-seed.redb");
    let _ = fs::remove_file(&file);
    let _ = fs::remove_file(openkeri_store::seal_path(&file));
    {
        let mut db = openkeri_store::File::open(&file).expect("a redb file");
        let changes: Vec<_> = records
            .iter()
            .map(|(t, k, v)| openkeri::store::Change::put(t, k.clone(), v.clone()))
            .collect();
        openkeri::store::Store::apply(&mut db, &changes).expect("the world is written");
    }
    corpus.put("redb_file", fs::read(&file).ok());
    let _ = fs::remove_file(&file);
    let _ = fs::remove_file(openkeri_store::seal_path(&file));
    corpus.put("never_accepts_kel", [kel.clone()]);
    corpus.put(
        "never_accepts_acdc",
        world.credentials.iter().map(|c| {
            let mut seed = (c.raw.len() as u16).to_be_bytes().to_vec();
            seed.extend(&c.raw);
            seed.extend(&kel);
            seed.extend(&tel);
            seed
        }),
    );
    corpus.put(
        "routed",
        [replies.clone()]
            .into_iter()
            .chain(messages.iter().cloned()),
    );
    corpus.put("never_accepts_reply", [replies.clone()]);
    let small = vec![
        [vec![1u8], format!("http://example.com/oobi/{pre}/witness").into_bytes()].concat(),
        [vec![1u8], b"http://example.com/.well-known/keri/oobi/EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".to_vec()].concat(),
        [vec![3u8], json!({"i": pre, "s": "0", "d": pre}).to_string().into_bytes()].concat(),
        [vec![4u8], json!([[["1/2", "1/2", "1/2"]], [0, 1]]).to_string().into_bytes()].concat(),
        [vec![4u8], json!(["2", [0, 2]]).to_string().into_bytes()].concat(),
        [vec![6u8], b"-a-b-0".to_vec()].concat(),
        [vec![7u8], b"-a-b\0{\"a\":{\"b\":1}}".to_vec()].concat(),
        [vec![8u8], json!({"d": "", "x": 1}).to_string().into_bytes()].concat(),
    ];
    let encrypted = openkeri::cipher::encrypt(
        'X',
        &openkeri::cipher::public_from_signing_key(&world::signer(7).public_key())
            .unwrap_or_default(),
        b"secret",
        &[1u8; 32],
    )
    .map(|c| [vec![0u8], c.into_bytes()].concat());
    corpus.put("small_parsers", small.into_iter().chain(encrypted.ok()));
    corpus.put("tsp_message", openkeri_fuzz::targets::tsp_seeds());
    corpus.put("tsp_payload", openkeri_fuzz::targets::tsp_payload_seeds());
    corpus.put("tsp_hop", openkeri_fuzz::targets::tsp_hop_seeds());
    corpus.put("tsp_wire", openkeri_fuzz::targets::tsp_wire_seeds());
    corpus.put("webs", openkeri_fuzz::targets::webs_seeds());
    corpus.put("webs_resolve", openkeri_fuzz::targets::webs_resolve_seeds());
    let _ = (Endpoints::new(), DT1, Message::parse_bytes(b""));
}
