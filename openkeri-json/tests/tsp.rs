//! The operations of the Trust Spanning Protocol: the vectors of the protocol's Appendix A
//! read and opened through the one function, messages made and opened, a KERI identifier, and
//! a table of relationships with a referral, a nested relationship, a route, and its records
//! written and read back.

use openkeri::cesr;
use serde_json::{json, Value};

fn call(operation: &str, arguments: Value) -> Value {
    serde_json::from_str(&openkeri_json::call(operation, &arguments.to_string())).unwrap()
}

#[track_caller]
fn ask(operation: &str, arguments: Value) -> Value {
    let answer = call(operation, arguments);
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

#[track_caller]
fn refused(operation: &str, arguments: Value, why: &str) {
    let answer = call(operation, arguments);
    assert_eq!(answer["ok"], false, "{operation}: {answer}");
    let reason = answer["error"].as_str().unwrap();
    assert!(reason.contains(why), "{operation}: '{reason}', not '{why}'");
}

/// One identifier of an endpoint, a `did:peer:4`: its keys as others know them, the same with
/// the long form as the identifier, and each with what its holder alone has.
struct Party {
    vid: Value,
    did: Value,
    keys: Value,
    ours: Value,
    /// As `ours`, written by the long form: how an invite introduces the identifier.
    introduced: Value,
    private: Value,
}

fn seed(n: u8) -> String {
    cesr::encode("A", &[n; 32]).unwrap()
}

fn party(n: u8) -> Party {
    let seed = seed(n);
    let signing = ask("key", json!({ "seed": seed }));
    let x25519 = ask("hpke.key", json!({ "seed": seed }));
    let peer = ask(
        "tsp.peer",
        json!({
            "signing": signing["key"], "encryption": x25519["public"],
            "endpoint": format!("tcp://127.0.0.1:{}", 1300 + n as u16),
        }),
    );
    let resolved = ask("tsp.keys", json!({ "did": peer["did"] }));
    assert_eq!(resolved["keys"]["vid"], peer["vid"]);
    assert_eq!(resolved["keys"]["signing"], json!([signing["key"]]));
    assert_eq!(resolved["keys"]["threshold"], "1");
    assert_eq!(resolved["keys"]["encryption"], x25519["public"]);
    assert_eq!(
        resolved["endpoint"],
        format!("tcp://127.0.0.1:{}", 1300 + n as u16)
    );
    let keys = resolved["keys"].clone();
    let mut ours = keys.clone();
    ours["seeds"] = json!([{ "index": 0, "seed": seed }]);
    ours["private"] = x25519["private"].clone();
    let mut introduced = ours.clone();
    introduced["vid"] = peer["did"].clone();
    Party {
        vid: peer["vid"].clone(),
        did: peer["did"].clone(),
        keys,
        ours,
        introduced,
        private: x25519["private"].clone(),
    }
}

/// The keys of a party under the long form of its identifier: how the one who takes an
/// invite that introduces it knows it.
fn long(party: &Party) -> Value {
    let mut keys = party.keys.clone();
    keys["vid"] = party.did.clone();
    keys
}

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../openkeri-tsp/tests/data/tsp_sdk-vectors.json"
    ))
    .unwrap()
}

/// A key of the file, which writes 32 bytes in unpadded Base64, under a CESR code.
fn coded(code: &str, value: &Value) -> String {
    let text = value.as_str().unwrap();
    let raw = cesr::b64_decode(&format!("{text}A")).unwrap();
    cesr::encode(code, &raw[..32]).unwrap()
}

#[test]
fn the_vectors_of_appendix_a_are_read_and_opened() {
    let file = vectors();
    let mut opened = 0;
    for vector in file["vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let text = vector["message"].as_str().unwrap();
        if vector["expect"]["signature"] == "MlDsa65" {
            // The post-quantum vector is for the experiment, which the interface leaves out.
            refused("tsp.read", json!({ "message": text }), "signature code");
            continue;
        }
        let of = |role: &str| &file["vids"][vector[role].as_str().unwrap()];
        let keys = |role: &str| ask("tsp.keys", json!({ "did": of(role)["idLongForm"] }));
        let (sender, receiver) = (keys("sender")["keys"].clone(), keys("receiver"));
        assert_eq!(sender["vid"], of("sender")["id"], "{name}");
        assert_eq!(receiver["endpoint"], of("receiver")["transport"], "{name}");
        let mut receiver = receiver["keys"].clone();
        receiver["private"] = coded("O", &of("receiver")["enckey"]).into();

        let suite = match vector["expect"]["crypto"].as_str().unwrap() {
            "HpkeBase" => json!("hpke"),
            "SealedBox" => json!("sealed_box"),
            _ => Value::Null,
        };
        let read = ask("tsp.read", json!({ "message": text }));
        assert_eq!(read["sender"], sender["vid"], "{name}");
        assert_eq!(read["receiver"], receiver["vid"], "{name}");
        assert_eq!(read.get("suite").unwrap_or(&Value::Null), &suite, "{name}");

        let open = json!({ "message": text, "sender": sender, "receiver": receiver });
        let payload = ask("tsp.open", open.clone());
        let kind = match vector["layout"][1].as_str().unwrap() {
            "XSCS" => "application",
            "XHOP" => "hop",
            "XRFI" => "invite",
            "XRFA" => "accept",
            "XRFD" => "decline",
            other => panic!("{other}"),
        };
        assert_eq!(payload["kind"], kind, "{name}");
        assert_eq!(payload["sender"], sender["vid"], "{name}");
        assert_eq!(payload["signed_by"], json!([0]), "{name}");
        match vector["expect"]["payload"]["content"].as_str() {
            Some(content) => assert_eq!(payload["body"], content, "{name}"),
            None => assert!(payload.get("body").is_none(), "{name}"),
        }
        if kind == "hop" {
            // What is inside is a whole message, which reads.
            ask("tsp.read", json!({ "message": payload["inner"] }));
        }

        // The binary form is the same message.
        let binary = cesr::b64_encode(&cesr::to_binary(text).unwrap());
        let mut as_bytes = open.clone();
        as_bytes["message"] = json!({ "bytes": binary });
        assert_eq!(ask("tsp.open", as_bytes), payload, "{name}");

        // No one else opens it, and it is no one else's.
        if !suite.is_null() {
            let mut other = open.clone();
            other["receiver"]["private"] = coded("O", &of("sender")["enckey"]).into();
            refused("tsp.open", other, "");
            let mut none = open.clone();
            none["receiver"] = Value::Null;
            refused("tsp.open", none, "");
        }
        let mut forged = open.clone();
        forged["sender"] = receiver.clone();
        refused("tsp.open", forged, "");
        opened += 1;
    }
    assert_eq!(opened, 10);
}

#[test]
fn a_message_is_made_and_opened_under_either_cipher() {
    let (alice, bob) = (party(1), party(2));
    for (suite, body) in [
        ("hpke", json!("é 漢 🔑")),
        (
            "sealed_box",
            json!({ "bytes": cesr::b64_encode(&[0xff, 0x00, 0xfe]) }),
        ),
    ] {
        let seal = json!({
            "sender": alice.ours, "receiver": bob.keys, "body": body, "pad": 7, "suite": suite,
        });
        let (one, two) = (ask("tsp.seal", seal.clone()), ask("tsp.seal", seal));
        // Each seals with bytes of its own.
        assert_ne!(one["message"], two["message"]);
        let read = ask("tsp.read", json!({ "message": one["message"] }));
        assert_eq!(
            read,
            json!({ "sender": alice.vid, "receiver": bob.vid, "suite": suite, "ok": true })
        );
        let open = json!({ "message": one["message"], "sender": alice.keys, "receiver": bob.ours });
        let payload = ask("tsp.open", open.clone());
        assert_eq!(payload["kind"], "application");
        assert_eq!(payload["body"], body);
        assert_eq!(payload["suite"], suite);
        assert_eq!(payload["written"], alice.vid);

        // The text of a message is the message too.
        let raw = cesr::b64_decode(one["message"]["bytes"].as_str().unwrap()).unwrap();
        let mut as_text = open.clone();
        as_text["message"] = cesr::to_text(&raw).unwrap().into();
        assert_eq!(ask("tsp.open", as_text), payload);

        let mut other = open.clone();
        other["receiver"] = alice.ours.clone();
        refused("tsp.open", other, "");
        let mut unsealed = open.clone();
        unsealed["receiver"]["private"] = Value::Null;
        refused("tsp.open", unsealed, "has no 'private'");
    }

    // A signed-only message, to someone and to no one, opens with no private key.
    for receiver in [json!(bob.vid), Value::Null] {
        let sign = json!({ "sender": alice.ours, "receiver": receiver, "body": "in the clear" });
        let message = ask("tsp.sign", sign)["message"].clone();
        let read = ask("tsp.read", json!({ "message": message }));
        assert!(read.get("suite").is_none());
        assert_eq!(read.get("receiver").unwrap_or(&Value::Null), &receiver);
        let payload = ask(
            "tsp.open",
            json!({ "message": message, "sender": alice.keys }),
        );
        assert_eq!(payload["body"], "in the clear");
        assert!(payload.get("suite").is_none());
        refused(
            "tsp.open",
            json!({ "message": message, "sender": bob.keys }),
            "",
        );
    }

    // Padding alone, and a decline by its digest, which a table's `ended` asks for.
    let padding = json!({ "sender": alice.ours, "receiver": bob.keys, "pad": 32 });
    let message = ask("tsp.padding", padding)["message"].clone();
    let open = json!({ "message": message, "sender": alice.keys, "receiver": bob.ours });
    assert_eq!(ask("tsp.open", open)["kind"], "padding");
    let digest = json!(openkeri::digest::digest("I", b"an invite").unwrap());
    let decline = json!({ "sender": alice.ours, "receiver": bob.keys, "digest": digest });
    let message = ask("tsp.decline", decline)["message"].clone();
    let open = json!({ "message": message, "sender": alice.keys, "receiver": bob.ours });
    let payload = ask("tsp.open", open);
    assert_eq!(
        (&payload["kind"], &payload["digest"]),
        (&json!("decline"), &digest)
    );
}

#[test]
fn what_cannot_be_read_is_refused_and_no_refusal_quotes_a_key() {
    let (alice, bob) = (party(1), party(2));
    let seal = json!({ "sender": alice.ours, "receiver": bob.keys, "body": "a" });
    let change = |name: &str, value: Value| {
        let mut changed = seal.clone();
        match name.split_once('.') {
            Some((map, entry)) => changed[map][entry] = value,
            None => changed[name] = value,
        }
        changed
    };
    for (arguments, why) in [
        (
            change("sender", Value::Null),
            "'sender' is missing or is not a map",
        ),
        (change("sender.seeds", Value::Null), "has no 'seeds'"),
        (
            change("sender.seeds", json!([{ "index": 0, "seed": seed(9) }])),
            "is not the key",
        ),
        (
            change("sender.seeds", json!([{ "index": 1, "seed": seed(1) }])),
            "no signing key 1",
        ),
        (
            change("sender.seeds", json!([{ "seed": seed(1) }])),
            "in 'sender': each of 'seeds'",
        ),
        (
            change(
                "sender.seeds",
                json!([{ "index": 0, "seed": alice.private }]),
            ),
            "in 'sender'",
        ),
        (change("sender.threshold", json!("2")), "threshold"),
        (
            change("sender.vid", json!("alice")),
            "in 'sender': an identifier is a DID or a URN",
        ),
        (
            change("receiver.encryption", Value::Null),
            "has no encryption key",
        ),
        (change("receiver.encryption", alice.private.clone()), ""),
        (change("receiver.signing", json!([])), "has no signing key"),
        (change("body", json!(7)), "'body'"),
        (change("pad", json!(-1)), "'pad' is not a number of bytes"),
        (
            change("pad", json!(1 << 21)),
            "padded with at most 1048576 bytes",
        ),
        (
            change("suite", json!("aes")),
            "'suite' is 'hpke' or 'sealed_box'",
        ),
    ] {
        let answer = call("tsp.seal", arguments.clone());
        assert_eq!(answer["ok"], false, "{arguments}");
        let reason = answer["error"].as_str().unwrap();
        assert!(reason.contains(why), "'{reason}', not '{why}'");
        for secret in [seed(1), seed(9), alice.private.as_str().unwrap().into()] {
            assert!(!reason.contains(&secret), "{reason}");
        }
    }
    refused(
        "tsp.nothing",
        json!({}),
        "'tsp.nothing' is not an operation of this crate",
    );
    refused(
        "tsp.table.nothing",
        json!({ "table": 0 }),
        "no table 0 is open",
    );
    refused("tsp.read", json!({ "message": "-EAB" }), "");
    refused("tsp.read", json!({}), "'message' is missing");
    refused("tsp.keys", json!({ "did": "did:peer:2abc" }), "");
    refused(
        "tsp.keys",
        json!({ "did": alice.did, "vid": alice.vid }),
        "both are given",
    );
    // Arguments that are not JSON are refused as `openkeri` refuses them.
    let bad = openkeri_json::call("tsp.read", "{\"message\": ");
    assert_eq!(bad, openkeri::api::call("said", "{\"message\": "));
}

/// A KERI identifier with one key, from the operations of `openkeri`: its prefix, its signed
/// inception, and what its holder has.
fn keri_identifier(n: u8) -> (Value, Value, Value) {
    let (now, next) = (seed(n), seed(n + 100));
    let key = ask("key", json!({ "seed": now }));
    let after = ask("key", json!({ "seed": next }));
    let icp = ask(
        "incept",
        json!({ "keys": [key["key"]], "next": [after["digest"]] }),
    );
    let sign = json!({ "seed": now, "text": icp["event"], "index": 0 });
    let signature = ask("sign", sign)["signature"].clone();
    let message = json!({ "event": icp["event"], "signatures": [signature] });
    let kel = ask("message", message)["message"].clone();
    let x25519 = ask("hpke.key", json!({ "seed": now }));
    let vid = ask("tsp.vid", json!({ "prefix": icp["pre"] }))["vid"].clone();
    assert_eq!(vid, format!("urn:keri:{}", icp["pre"].as_str().unwrap()));
    let keys = ask("tsp.keys", json!({ "vid": vid, "kel": kel }))["keys"].clone();
    assert_eq!(keys["signing"], json!([key["key"]]));
    // The message is sealed to the X25519 form of the first signing key.
    assert_eq!(keys["encryption"], x25519["public"]);
    let mut ours = keys.clone();
    ours["seeds"] = json!([{ "index": 0, "seed": now }]);
    ours["private"] = x25519["private"].clone();
    (keys, ours, kel)
}

#[test]
fn a_keri_identifier_sends_and_receives_with_the_keys_of_its_log() {
    let (alice, alice_ours, alice_kel) = keri_identifier(31);
    let (bob, bob_ours, _) = keri_identifier(32);
    let seal = json!({ "sender": alice_ours, "receiver": bob, "body": "from a log" });
    let message = ask("tsp.seal", seal)["message"].clone();
    let open = json!({ "message": message, "sender": alice, "receiver": bob_ours });
    assert_eq!(ask("tsp.open", open)["body"], "from a log");

    // The log of another identifier gives no keys for this one, and a did:webs names the
    // same prefix as the URN.
    refused(
        "tsp.keys",
        json!({ "vid": bob["vid"], "kel": alice_kel }),
        "the log has no event of",
    );
    let prefix = alice["vid"]
        .as_str()
        .unwrap()
        .strip_prefix("urn:keri:")
        .unwrap();
    let webs = format!("did:webs:example.com:{prefix}");
    let keys = ask("tsp.keys", json!({ "vid": webs, "kel": alice_kel }))["keys"].clone();
    assert_eq!(keys["vid"], webs);
    assert_eq!(keys["signing"], alice["signing"]);
    refused("tsp.keys", json!({ "vid": alice["vid"], "kel": "{}" }), "");
    refused("tsp.vid", json!({ "prefix": "not a prefix" }), "");
}

/// An endpoint: a table, and what it does with it.
struct End(Value);

impl End {
    fn new() -> Self {
        Self(ask("tsp.table.open", json!({}))["table"].clone())
    }

    fn with(&self, mut arguments: Value) -> Value {
        arguments["table"] = self.0.clone();
        arguments
    }

    #[track_caller]
    fn ask(&self, operation: &str, arguments: Value) -> Value {
        ask(&format!("tsp.table.{operation}"), self.with(arguments))
    }

    #[track_caller]
    fn refused(&self, operation: &str, arguments: Value, why: &str) {
        refused(&format!("tsp.table.{operation}"), self.with(arguments), why)
    }

    /// A message made by `operation`.
    #[track_caller]
    fn make(&self, operation: &str, arguments: Value) -> Value {
        self.ask(operation, arguments)["message"].clone()
    }

    /// Takes a message from `sender`, as its keys are known here, for `local`.
    #[track_caller]
    fn take(&self, message: &Value, sender: &Value, local: &Party) -> Value {
        self.ask(
            "receive",
            json!({ "message": message, "sender": sender, "local": local.ours }),
        )
    }

    fn state(&self, local: &Party, remote: &Party) -> Value {
        self.ask("state", json!({ "local": local.vid, "remote": remote.vid }))
    }

    fn records(&self) -> Value {
        self.ask("export", json!({}))["records"].clone()
    }

    /// Writes the records and reads them into a new table, which takes this one's place.
    fn restart(&mut self) {
        let records = self.records();
        assert_eq!(self.ask("close", json!({}))["closed"], true);
        self.refused("state", json!({}), "is open");
        self.0 = ask("tsp.table.open", json!({ "records": records }))["table"].clone();
        assert_eq!(self.records(), records);
    }
}

/// Forms the relationship of `a`, ours, and `b`, theirs, in both directions.
fn relate(ours: &End, a: &Party, theirs: &End, b: &Party) {
    let invite = ours.make(
        "invite",
        json!({ "sender": a.introduced, "receiver": b.keys }),
    );
    assert_eq!(theirs.take(&invite, &long(a), b)["event"], "invited");
    let accept = theirs.make("accept", json!({ "sender": b.ours, "receiver": a.keys }));
    assert_eq!(ours.take(&accept, &b.keys, a)["event"], "accepted");
}

#[test]
fn a_relationship_is_formed_used_kept_and_ended() {
    let (a, b) = (party(1), party(2));
    let (mut alice, mut bob) = (End::new(), End::new());
    assert_eq!(
        alice.state(&a, &b),
        json!({ "state": "none", "sends": false, "ok": true })
    );

    // Nothing is said before an invite.
    let hello = json!({ "sender": a.ours, "receiver": b.keys, "body": "hello" });
    alice.refused(
        "seal",
        hello.clone(),
        "a relationship starts with an invite",
    );

    // The invite introduces Alice by the long form of her identifier.
    let invite = alice.make(
        "invite",
        json!({ "sender": a.introduced, "receiver": b.keys }),
    );
    let invited = alice.state(&a, &b);
    assert_eq!(
        (&invited["state"], &invited["sends"]),
        (&json!("invited"), &json!(true))
    );
    alice.refused(
        "invite",
        json!({ "sender": a.introduced, "receiver": b.keys }),
        "still waits",
    );
    let event = bob.take(&invite, &long(&a), &b);
    assert_eq!(event["event"], "invited");
    assert_eq!(event["digest"], invited["digest"]);
    assert_eq!(event["reply_path"], json!([]));
    assert_eq!(bob.state(&b, &a)["state"], "received");
    // The same invite again changes nothing.
    assert_eq!(bob.take(&invite, &long(&a), &b)["event"], "invite_ignored");

    // Messages come one way until Bob answers. Both tables are written and read back first.
    let message = alice.make("seal", hello.clone());
    alice.restart();
    bob.restart();
    let event = bob.take(&message, &a.keys, &b);
    assert_eq!(
        event,
        json!({ "event": "application", "body": "hello", "ok": true })
    );
    bob.refused(
        "seal",
        json!({ "sender": b.ours, "receiver": a.keys, "body": "hello" }),
        "a relationship starts with an invite",
    );
    let accept = bob.make("accept", json!({ "sender": b.ours, "receiver": a.keys }));
    let event = alice.take(&accept, &b.keys, &a);
    assert_eq!(event["event"], "accepted");
    let (ours, theirs) = (alice.state(&a, &b), bob.state(&b, &a));
    assert_eq!(ours["state"], "both");
    assert_eq!(ours, theirs);
    assert_eq!(event["reply_digest"], ours["reply_digest"]);

    // A generic control message, and one that is not from the other side of a relationship.
    let control = json!({ "sender": b.ours, "receiver": a.keys, "body": "ping", "pad": 3 });
    let event = alice.take(&bob.make("control", control), &b.keys, &a);
    assert_eq!(
        event,
        json!({ "event": "control", "body": "ping", "ok": true })
    );
    let carol = party(3);
    let stray = json!({ "sender": carol.ours, "receiver": a.keys, "body": "hello" });
    let stray = ask("tsp.seal", stray)["message"].clone();
    let before = alice.records();
    alice.refused(
        "receive",
        json!({ "message": stray, "sender": carol.keys, "local": a.ours }),
        "",
    );
    assert_eq!(alice.records(), before);

    // Bob ends it. Alice's table removes it and asks for a decline in answer, which the
    // table no longer makes: `tsp.decline` does.
    let decline = bob.make("decline", json!({ "sender": b.ours, "receiver": a.keys }));
    assert_eq!(bob.state(&b, &a)["state"], "none");
    let event = alice.take(&decline, &b.keys, &a);
    assert_eq!(event["event"], "ended");
    assert_eq!(event["answer"], ours["digest"]);
    assert_eq!(alice.state(&a, &b)["state"], "none");
    alice.refused(
        "decline",
        json!({ "sender": a.ours, "receiver": b.keys }),
        "have no relationship",
    );
    let answer = json!({ "sender": a.ours, "receiver": b.keys, "digest": event["answer"] });
    let answer = ask("tsp.decline", answer)["message"].clone();
    bob.refused(
        "receive",
        json!({ "message": answer, "sender": a.keys, "local": b.ours }),
        "",
    );
    assert_eq!(
        alice.records(),
        json!({ "states": [], "waiting": [], "paths": [] })
    );
}

#[test]
fn a_referral_waits_in_the_records_and_is_answered_after_they_are_read_back() {
    let (a, b, a2, b2) = (party(1), party(2), party(5), party(6));
    let (mut alice, mut bob) = (End::new(), End::new());
    relate(&alice, &a, &bob, &b);

    let refer = json!({
        "sender": a.ours, "new": a2.ours, "written": a2.did, "receiver": b.keys,
    });
    let message = alice.make("refer", refer);
    let event = bob.take(&message, &a.keys, &b);
    assert_eq!(event["event"], "referred");
    assert_eq!(event["new"], a2.vid);
    // The form its keys are read from.
    assert_eq!(event["written"], a2.did);
    let resolved = ask("tsp.keys", json!({ "did": event["written"] }))["keys"].clone();
    assert_eq!(resolved, a2.keys);

    // Both ends keep what waits, and answer it after their tables were written and read.
    let waiting = bob.records()["waiting"].clone();
    assert_eq!(waiting[0]["kind"], "received");
    assert_eq!(waiting[0]["new"], a2.did);
    assert_eq!(alice.records()["waiting"][0]["kind"], "sent");
    alice.restart();
    bob.restart();

    // Not for keys that did not sign the referral.
    let mut forged = a.keys.clone();
    forged["vid"] = a2.vid.clone();
    let accept = json!({ "digest": event["digest"], "sender": b2.introduced, "receiver": forged });
    bob.refused("accept_referral", accept, "does not verify");
    let accept =
        json!({ "digest": event["digest"], "sender": b2.introduced, "receiver": resolved });
    let message = bob.make("accept_referral", accept);
    assert_eq!(alice.take(&message, &long(&b2), &a2)["event"], "accepted");
    assert_eq!(alice.state(&a2, &b2)["state"], "both");
    assert_eq!(bob.state(&b2, &a2), alice.state(&a2, &b2));
    assert_eq!(bob.records()["waiting"], json!([]));
    assert_eq!(alice.records()["waiting"], json!([]));

    // A second referral is declined, over the relationship it came over.
    let a3 = party(7);
    let refer = json!({ "sender": a.ours, "new": a3.ours, "written": a3.did, "receiver": b.keys });
    let event = bob.take(&alice.make("refer", refer), &a.keys, &b);
    let decline = json!({ "digest": event["digest"], "sender": b.ours, "receiver": a.keys });
    let message = bob.make("decline_referral", decline);
    let event = alice.take(&message, &b.keys, &a);
    assert_eq!(event, json!({ "event": "ended", "ok": true }));
    assert_eq!(alice.state(&a, &b)["state"], "both");

    // Records that cannot be read open no table.
    let mut records = alice.records();
    records["states"][0]["state"] = json!("friends");
    refused(
        "tsp.table.open",
        json!({ "records": records }),
        "'state' of a record",
    );
    let mut records = alice.records();
    records["states"][0]["digest"] = a.keys["signing"][0].clone();
    refused(
        "tsp.table.open",
        json!({ "records": records }),
        "not the digest of an invite",
    );
    let mut records = alice.records();
    let again = records["states"][0].clone();
    records["states"].as_array_mut().unwrap().push(again);
    refused(
        "tsp.table.open",
        json!({ "records": records }),
        "two states for one pair",
    );
    refused(
        "tsp.table.open",
        json!({ "records": [] }),
        "'records' is not a map",
    );
}

#[test]
fn a_nested_relationship_is_formed_inside_another_and_used_there() {
    let (a, b, a2, b2) = (party(1), party(2), party(5), party(6));
    let (mut alice, mut bob) = (End::new(), End::new());
    relate(&alice, &a, &bob, &b);

    let invite = json!({ "new": a2.introduced, "outer": a.ours, "receiver": b.keys });
    let message = alice.make("invite_nested", invite);
    let event = bob.take(&message, &a.keys, &b);
    assert_eq!(event["event"], "nested");
    // The inner message names its sender by the long form, and no receiver.
    assert_eq!(event["sender"], a2.did);
    assert!(event.get("receiver").is_none());
    assert_eq!(
        (&event["inside_local"], &event["inside_remote"]),
        (&b.vid, &a.vid)
    );
    let take = json!({ "nested": event["nested"], "sender": long(&a2) });
    // With the wrong keys it is refused, and waits still.
    let mut wrong = take.clone();
    wrong["sender"]["signing"] = b.keys["signing"].clone();
    bob.refused("receive_nested", wrong, "");
    let event = bob.ask("receive_nested", take.clone());
    assert_eq!(event["event"], "nested_invited");
    assert_eq!(event["new"], a2.vid);
    bob.refused("receive_nested", take, "no nested message 1 waits");

    alice.restart();
    bob.restart();
    let accept = json!({
        "digest": event["digest"], "new": b2.introduced, "their_new": a2.vid,
        "outer": b.ours, "receiver": a.keys,
    });
    let message = bob.make("accept_nested", accept);
    let event = alice.take(&message, &b.keys, &a);
    let take = json!({ "nested": event["nested"], "sender": long(&b2), "local": a2.ours });
    assert_eq!(alice.ask("receive_nested", take)["event"], "accepted");
    let state = alice.state(&a2, &b2);
    assert_eq!(state["state"], "both");
    assert_eq!(
        state["path"],
        json!({ "path": "nested", "inside_local": a.vid, "inside_remote": b.vid })
    );

    // A message of the nested relationship goes inside one of the outer relationship.
    let inner = json!({ "sender": a2.ours, "receiver": b2.keys, "body": "inside" });
    let inner = alice.make("seal", inner);
    let outer = json!({ "inner": inner, "outer": a.ours, "receiver": b.keys });
    let message = alice.make("nest", outer);
    let event = bob.take(&message, &a.keys, &b);
    assert_eq!((&event["sender"], &event["receiver"]), (&a2.vid, &b2.vid));
    // A nested message that is not wanted is forgotten.
    let again = bob.take(&message, &a.keys, &b);
    let forget = json!({ "nested": again["nested"] });
    assert_eq!(bob.ask("forget", forget.clone())["forgotten"], true);
    assert_eq!(bob.ask("forget", forget)["forgotten"], false);
    let take = json!({ "nested": event["nested"], "sender": a2.keys, "local": b2.ours });
    let event = bob.ask("receive_nested", take);
    assert_eq!(
        event,
        json!({ "event": "application", "body": "inside", "ok": true })
    );

    // Nowhere else: straight to Bob's nested identifier it is refused.
    let c = party(3);
    relate(&alice, &a, &End::new(), &c);
    let elsewhere = json!({ "inner": inner, "outer": a.ours, "receiver": c.keys });
    alice.refused("nest", elsewhere, "no relationship nested inside");
}

#[test]
fn a_message_goes_over_a_route_through_an_intermediary() {
    // Alice and Bob both chose P, which knows Alice as a1 and Bob as b1.
    let (a1, a2, b1, b2) = (party(1), party(2), party(3), party(4));
    let (p1, p2) = (party(11), party(12));
    let (alice, bob, p) = (End::new(), End::new(), End::new());
    relate(&alice, &a1, &p, &p1);
    relate(&p, &p2, &bob, &b1);

    let route = json!({
        "local": a2.vid, "remote": b2.vid, "via": a1.vid, "hops": [p1.vid, b1.vid],
    });
    alice.ask("set_route", route.clone());
    let mut circle = route.clone();
    circle["hops"] = json!([p1.vid, a1.vid]);
    alice.refused("set_route", circle, "which is ours");
    assert_eq!(
        alice.state(&a2, &b2)["path"],
        json!({ "path": "routed", "via": a1.vid, "hops": [p1.vid, b1.vid] })
    );

    // The invite asks for its answer over the way back: Bob's intermediary, and Alice as
    // that one knows her.
    let invite = json!({
        "sender": a2.introduced, "receiver": b2.keys, "reply_path": [p1.vid, a1.vid],
    });
    let inner = alice.make("invite", invite);
    let outer = json!({ "inner": inner, "via": a1.ours, "first": p1.keys });
    let message = alice.make("route", outer);

    // The intermediary is given the next hop and the inner message, which it sends on.
    let event = p.take(&message, &a1.keys, &p1);
    assert_eq!(event["event"], "forward");
    assert_eq!((&event["next"], &event["hops"]), (&b1.vid, &json!([])));
    let forward = json!({
        "next": event["next"], "hops": event["hops"], "inner": event["inner"],
        "sender": p2.ours, "receiver": b1.keys,
    });
    let mut astray = forward.clone();
    astray["receiver"] = a1.keys.clone();
    p.refused("forward", astray, "the message goes on to");
    let message = p.make("forward", forward);

    let event = bob.take(&message, &p2.keys, &b1);
    assert_eq!(event["event"], "nested");
    let take = json!({ "nested": event["nested"], "sender": long(&a2), "local": b2.ours });
    let event = bob.ask("receive_nested", take);
    assert_eq!(event["event"], "invited");
    assert_eq!(event["reply_path"], json!([p1.vid, a1.vid]));
    assert_eq!(
        bob.state(&b2, &a2)["path"],
        json!({ "path": "reply", "hops": [p1.vid, a1.vid] })
    );

    // Bob puts his own first hop before the path the invite gave, and answers over it.
    let back = json!({ "local": b2.vid, "remote": a2.vid, "via": b1.vid, "ours": [p2.vid] });
    let mut none = back.clone();
    none["ours"] = json!([]);
    bob.refused("set_route_back", none, "none is given");
    bob.ask("set_route_back", back);
    assert_eq!(
        bob.state(&b2, &a2)["path"],
        json!({ "path": "routed", "via": b1.vid, "hops": [p2.vid, p1.vid, a1.vid] })
    );
    // The records hold the route, and a table read from them has it.
    let records = bob.records();
    assert_eq!(records["paths"][0]["path"], "routed");
    let read = ask("tsp.table.open", json!({ "records": records }));
    let same = json!({ "table": read["table"] });
    assert_eq!(ask("tsp.table.export", same)["records"], records);
}

#[test]
fn a_table_is_of_the_thread_that_opened_it() {
    let table = ask("tsp.table.open", json!({}))["table"].clone();
    let elsewhere = table.clone();
    std::thread::spawn(move || {
        refused("tsp.table.export", json!({ "table": elsewhere }), "is open");
    })
    .join()
    .unwrap();
    assert_eq!(
        ask("tsp.table.close", json!({ "table": table }))["closed"],
        true
    );
    assert_eq!(
        ask("tsp.table.close", json!({ "table": table }))["closed"],
        false
    );
    refused(
        "tsp.table.export",
        json!({}),
        "'table' is missing or is not a number",
    );
}
