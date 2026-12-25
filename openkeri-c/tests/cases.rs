//! `packages/cases.json`: calls with the text each one answers, which every language package makes
//! and must get back. Here the file is held to `openkeri::api::call`. To write it again:
//! `OPENKERI_WRITE_CASES=1 cargo test -p openkeri-c --test cases`.

use serde_json::{json, Value};

/// One call. The arguments and the answer are text, since the order of the fields matters: a digest
/// is taken over them in the order they came.
fn case(cases: &mut Vec<Value>, what: &str, operation: &str, arguments: Value) -> Value {
    let arguments = arguments.to_string();
    let answer = openkeri::api::call(operation, &arguments);
    cases.push(json!({
        "what": what, "operation": operation, "arguments": arguments, "answer": answer,
    }));
    serde_json::from_str(&answer).unwrap()
}

fn cases() -> Vec<Value> {
    let mut c = Vec::new();
    let salt = "0AAwMTIzNDU2Nzg5YWJjZGVm";
    let key = json!({ "salt": salt, "tier": "test" });
    let first = case(&mut c, "a key from a salt", "keep.key", key);
    let key = json!({ "salt": salt, "tier": "test", "ridx": 1 });
    let next = case(&mut c, "the key after it", "keep.key", key);
    let next = case(
        &mut c,
        "the digest of a key",
        "key",
        json!({ "seed": next["seed"] }),
    );
    let icp = json!({ "keys": [first["key"]], "next": [next["digest"]] });
    let icp = case(&mut c, "an inception", "incept", icp);
    let sign = json!({ "seed": first["seed"], "text": icp["event"], "index": 0 });
    let signed = case(&mut c, "a signature on it", "sign", sign);
    let message = json!({ "event": icp["event"], "signatures": [signed["signature"]] });
    let message = case(&mut c, "the signed message", "message", message);
    let verify =
        json!({ "messages": message["message"], "registry_events": [], "credentials": [] });
    case(&mut c, "the log verified", "verify", verify);
    let sad = json!({ "d": "", "zebra": 1, "apple": 2, "mango": { "z": 1, "a": 2 } });
    case(
        &mut c,
        "a digest over fields that are not in alphabetical order",
        "said",
        json!({ "data": sad }),
    );
    let sad = json!({ "d": "", "text": "é 漢 🔑 \u{0} \u{7f} \" \\ / \n \u{2028}" });
    case(
        &mut c,
        "text beyond ASCII, a NUL and escapes",
        "said",
        json!({ "data": sad }),
    );
    let sad = json!({ "d": "", "no": false, "none": null, "n": -7, "list": [[], {}, "", 0] });
    case(&mut c, "each kind of value", "said", json!({ "data": sad }));
    case(
        &mut c,
        "an operation that does not exist",
        "no-such-operation",
        json!({}),
    );
    case(&mut c, "a missing argument", "key", json!({}));
    c
}

#[test]
fn the_cases_are_what_the_api_answers() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../packages/cases.json");
    let text = serde_json::to_string_pretty(&cases()).unwrap() + "\n";
    if std::env::var_os("OPENKERI_WRITE_CASES").is_some() {
        std::fs::write(path, &text).unwrap();
    }
    let held = std::fs::read_to_string(path).unwrap();
    assert_eq!(held.replace("\r\n", "\n"), text);
}
