//! `packages/cases.json`: calls with the text each one answers, which every language package makes
//! and must get back. Here the file is held to `openkeri_json::call`. To write it again:
//! `OPENKERI_WRITE_CASES=1 cargo test -p openkeri-c --test cases`.

use serde_json::{json, Value};

/// One call. The arguments and the answer are text, since the order of the fields matters: a digest
/// is taken over them in the order they came.
fn case(cases: &mut Vec<Value>, what: &str, operation: &str, arguments: Value) -> Value {
    let arguments = arguments.to_string();
    let answer = openkeri_json::call(operation, &arguments);
    cases.push(json!({
        "what": what, "operation": operation, "arguments": arguments, "answer": answer,
    }));
    serde_json::from_str(&answer).unwrap()
}

/// A call whose answer a later case is made from, and which is not a case itself.
fn made(operation: &str, arguments: Value) -> Value {
    let answer: Value =
        serde_json::from_str(&openkeri_json::call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

/// The text of a value that holds some.
fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// did:webs: an identifier with a registry designates its two aliases, publishes its two files
/// and resolves them. `message` is its signed inception.
fn webs(c: &mut Vec<Value>, seed: &Value, icp: &Value, message: &Value) {
    let (pre, dt) = (&icp["pre"], "2026-12-25T10:00:00.000000+00:00");
    // An interaction event that anchors `seals`, signed, as a message.
    let anchor = |sn: u64, prior: &Value, seals: Value| {
        let ixn = made(
            "interact",
            json!({ "pre": pre, "sn": sn, "prior": prior, "data": seals }),
        );
        let sign = json!({ "seed": seed, "text": ixn["event"], "index": 0 });
        let signed = made("sign", sign);
        let message = json!({ "event": ixn["event"], "signatures": [signed["signature"]] });
        (ixn, made("message", message))
    };
    // A registry event with the place of the key event that anchors it.
    let anchored = |event: &Value, at: u64, ixn: &Value| {
        let message =
            json!({ "event": event["event"], "source_sn": at, "source_said": ixn["said"] });
        made("message", message)
    };
    let seal = |of: &Value| {
        made(
            "seal",
            json!({ "pre": of["pre"], "sn": 0, "said": of["said"] }),
        )
    };

    case(
        c,
        "a did:webs of the specification, with a port and a path",
        "webs.parse",
        json!({ "did": "did:webs:example.com%3a3000:user:alice:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR" }),
    );
    case(
        c,
        "a did:webs with a version and a form for its keys",
        "webs.parse",
        json!({ "did": format!("did:webs:example.com:{}?versionId=1&transformKeys=CesrKey", text(pre)) }),
    );
    case(
        c,
        "an identifier that is not a did:webs",
        "webs.parse",
        json!({ "did": format!("did:web:example.com:{}", text(pre)) }),
    );
    let did = case(
        c,
        "a did:webs written",
        "webs.did",
        json!({ "host": "example.com", "aid": pre }),
    );

    let registry = made(
        "registry",
        json!({ "issuer": pre, "nonce": "0ABhY2Rjc3BlY3dvcmtyYXdh" }),
    );
    let (first, first_message) = anchor(1, &icp["said"], json!([seal(&registry)["seal"]]));
    let designate = json!({
        "issuer": pre, "registry": registry["pre"], "ids": [did["web"], did["did"]], "dt": dt,
    });
    let credential = case(
        c,
        "a designated aliases credential",
        "webs.designate",
        designate,
    );
    let issue = json!({ "credential": credential["said"], "registry": registry["pre"], "dt": dt });
    let issued = made("issue", issue);
    let (second, second_message) = anchor(2, &first["said"], json!([seal(&issued)["seal"]]));
    let stream = [
        text(&message["message"]),
        text(&first_message["message"]),
        text(&second_message["message"]),
        text(&anchored(&registry, 1, &first)["message"]),
        text(&anchored(&issued, 2, &second)["message"]),
    ]
    .concat();

    let held = json!({ "aid": pre, "stream": stream, "credentials": [credential["credential"]] });
    case(
        c,
        "the aliases an identifier designates",
        "webs.designated",
        held,
    );
    let publish =
        json!({ "did": did["did"], "stream": stream, "credentials": [credential["credential"]] });
    let files = case(c, "the two files of a did:webs", "webs.publish", publish);
    let resolve = json!({
        "did": did["did"], "did_json": files["did_json"], "keri_cesr": files["keri_cesr"],
    });
    let resolved = case(
        c,
        "a did:webs resolved from its two files",
        "webs.resolve",
        resolve,
    );
    assert_eq!(resolved["resolved"], true, "{resolved}");
    let earlier = json!({
        "did": format!("{}?versionId=2&transformKeys=Multikey", text(&did["did"])),
        "stream": files["keri_cesr"],
    });
    case(
        c,
        "the document from a stream, with its keys in another form",
        "webs.document",
        earlier,
    );
    case(
        c,
        "a document in its did:web form",
        "webs.to_web",
        json!({ "document": files["document"] }),
    );

    // Refusals. A resolution that fails is an answer; a call that cannot be read is refused.
    let other = text(&files["did_json"]).replace("\"kty\": \"OKP\"", "\"kty\": \"EC\"");
    assert_ne!(other, text(&files["did_json"]));
    let resolve = json!({ "did": did["did"], "did_json": other, "keri_cesr": files["keri_cesr"] });
    let failed = case(
        c,
        "a did.json that is not the one the stream gives",
        "webs.resolve",
        resolve,
    );
    assert_eq!(failed["resolved"], false, "{failed}");
    let resolve = json!({ "did": did["did"], "did_json": files["did_json"], "keri_cesr": null });
    case(
        c,
        "a keri.cesr that was not fetched",
        "webs.resolve",
        resolve,
    );
    let publish = json!({ "did": did["did"], "stream": stream });
    case(
        c,
        "an identifier that designated no alias",
        "webs.publish",
        publish,
    );
    let cut = &stream[..stream.len() - 8];
    let publish =
        json!({ "did": did["did"], "stream": cut, "credentials": [credential["credential"]] });
    case(c, "a stream cut short", "webs.publish", publish);
    case(
        c,
        "a did:webs operation that does not exist",
        "webs.fetch",
        json!({}),
    );
}

/// HPKE in base mode: the keys of a seed, and the cipher of RFC 9180's vector opened. Sealing
/// draws new bytes each time, so no case seals: each package seals and opens in a test.
fn hpke(c: &mut Vec<Value>, seed: &Value, key: &Value) {
    use openkeri::cesr;
    let unhex = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    };
    case(
        c,
        "the X25519 keys of a seed",
        "hpke.key",
        json!({ "seed": seed }),
    );
    case(
        c,
        "the X25519 key of a signing key",
        "hpke.key",
        json!({ "key": key }),
    );
    // RFC 9180, appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base
    // mode, the first encryption. The encapsulated key and the ciphertext, under a `5F` code.
    let private = unhex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
    let sealed = unhex(concat!(
        "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
        "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
    ));
    let cipher = cesr::Primitive::variable('F', &sealed)
        .unwrap()
        .text()
        .unwrap();
    let open = |aad: &str| {
        json!({
            "cipher": cipher, "private": cesr::encode("O", &private).unwrap(),
            "info": "Ode on a Grecian Urn", "aad": aad,
        })
    };
    let opened = case(
        c,
        "the cipher of RFC 9180, appendix A.2.1, opened",
        "hpke.open",
        open("Count-0"),
    );
    assert_eq!(opened["plain"], "Beauty is truth, truth beauty");
    case(
        c,
        "an HPKE cipher under other associated data",
        "hpke.open",
        open("Count-1"),
    );
    let other = json!({ "cipher": key, "private": cesr::encode("O", &private).unwrap() });
    case(
        c,
        "a primitive that is not an HPKE cipher",
        "hpke.open",
        other,
    );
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
    webs(&mut c, &first["seed"], &icp, &message);
    hpke(&mut c, &first["seed"], &first["key"]);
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
