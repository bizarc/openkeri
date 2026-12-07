// Chapter 1: the first call. A self-addressing identifier (SAID) is the
// digest of the data that holds it. The crate computes one two ways: with the
// Rust function, and with the JSON interface that the WebAssembly build exports.

use openkeri::api;
use openkeri::said::{saidify, verify, Sad};
use serde_json::json;

fn main() -> openkeri::Result<()> {
    // The Rust function: a map with an empty `d` field comes back with its digest in `d`.
    let note = json!({ "d": "", "note": "the first call" });
    let map: Sad = note.as_object().cloned().expect("a map");
    let done = saidify(&map, &["d"])?;
    println!("said     {}", done["d"].as_str().expect("text"));
    println!("verifies {}", verify(&done, &["d"]));

    // Change one character and the digest no longer matches the data.
    let mut changed = done.clone();
    changed.insert("note".into(), json!("the first call."));
    println!("changed  {}", verify(&changed, &["d"]));

    // The JSON interface: the same operation as text in, text out.
    let answer = api::call("said", &json!({ "data": note }).to_string());
    println!("json     {answer}");
    Ok(())
}
