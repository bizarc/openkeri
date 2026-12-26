//! Publishing and resolving from bytes: the two files made from what a controller holds
//! resolve to the derived document, and each step of the procedure refuses what breaks it.

mod common;

use common::*;
use openkeri::event::{interact, seal, Message};
use openkeri_webs::{aliases, publish, resolve, Controller, Did, Fault, Metadata, Published};
use serde_json::{json, Value};

fn ok(asked: &str, files: &Published) -> (Value, Metadata) {
    let resolution = resolve(asked, Some(&files.did_json), Some(&files.keri_cesr));
    assert_eq!(resolution.error, None);
    (resolution.document.unwrap(), resolution.metadata.unwrap())
}

/// The resolution fails with `fault`, in words that have `why`, and gives no document.
fn fails(asked: &str, did_json: Option<&[u8]>, keri_cesr: Option<&[u8]>, fault: Fault, why: &str) {
    let resolution = resolve(asked, did_json, keri_cesr);
    let (got, detail) = resolution.error.clone().expect("a failure");
    assert_eq!(got, fault, "{detail}");
    assert!(detail.contains(why), "failed with: {detail}");
    assert_eq!((&resolution.document, &resolution.metadata), (&None, &None));
    let result = resolution.to_json();
    assert_eq!(result["didDocument"], Value::Null);
    assert_eq!(result["didDocumentMetadata"], json!({}));
    assert_eq!(
        result["didResolutionMetadata"]["error"]["type"],
        fault.url()
    );
}

fn invalid(asked: &str, did_json: &[u8], keri_cesr: &[u8], why: &str) {
    fails(
        asked,
        Some(did_json),
        Some(keri_cesr),
        Fault::InvalidDidDocument,
        why,
    );
}

/// The messages of a stream, to change one and write the stream again.
fn messages(stream: &[u8]) -> Vec<Message> {
    Message::parse_bytes(stream).unwrap()
}

fn written(messages: &[Message]) -> Vec<u8> {
    messages
        .iter()
        .flat_map(|m| m.encode_bytes().unwrap())
        .collect()
}

#[test]
fn what_is_published_resolves_to_the_derived_document() {
    let world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let (document, metadata) = ok(did.as_str(), &files);
    assert_eq!(document, files.derived.document);
    assert_eq!(metadata, files.derived.metadata);
    assert_eq!(document["id"], did.as_str());
    assert_eq!(document["alsoKnownAs"], json!([did.web(), did.keri()]));
    // The registry is anchored at 1 and the issuance at 2.
    assert_eq!(metadata.version, 2);
    // did.json is the did:web form, as JSON text that ends with a line break.
    let published: Value = serde_json::from_slice(&files.did_json).unwrap();
    assert_eq!(published["id"], did.web());
    assert_eq!(published["alsoKnownAs"], json!([did.as_str(), did.keri()]));
    assert_eq!(files.did_json.last(), Some(&b'\n'));
    // The result, as DID Resolution writes it.
    let result = resolve(did.as_str(), Some(&files.did_json), Some(&files.keri_cesr)).to_json();
    assert_eq!(
        serde_json::to_string(&result).unwrap(),
        serde_json::to_string(&json!({
            "didDocument": document,
            "didResolutionMetadata": { "contentType": "application/did+json" },
            "didDocumentMetadata": { "versionId": "2", "equivalentId": [] },
        }))
        .unwrap()
    );
}

/// The stream is the logs, the replies, the registry, and the credential with the place of
/// its issuance, in that order, and reads back as the same messages.
#[test]
fn the_stream_is_written_in_the_order_of_the_reference_implementation() {
    let mut world = World::witnessed();
    for (w, url) in world
        .witnesses
        .iter()
        .zip(["http://w1.example/", "http://w2.example/"])
    {
        location(&mut world.endpoints, &world.s.log, w, "http", url, T0);
    }
    let ids = world.s.aliases();
    let credential = world.designate(&ids);
    let files = world.publish();
    let read = messages(&files.keri_cesr);
    let kinds: Vec<&str> = read.iter().map(|m| m.event.ilk()).collect();
    assert_eq!(kinds, ["icp", "ixn", "ixn", "rpy", "rpy", "vcp", "iss", ""]);
    assert_eq!(written(&read), files.keri_cesr);
    // The credential is last, with the event that issued it: keripy's seal source triple.
    let last = read.last().unwrap();
    assert_eq!(last.event.said(), credential.said());
    let iss = &read[6].event;
    assert_eq!(
        last.seals,
        vec![openkeri::seal::Seal::Event {
            i: credential.said().into(),
            s: 0,
            d: iss.said().into()
        }]
    );
    let text = String::from_utf8(files.keri_cesr.clone()).unwrap();
    assert!(
        text.contains("-IAB"),
        "the triple is under keripy's count code"
    );
    let (document, _) = ok(world.s.did().as_str(), &files);
    assert_eq!(document["service"].as_array().unwrap().len(), 2);
    // Publishing twice gives the same bytes.
    assert_eq!(world.publish(), files);
}

#[test]
fn a_text_that_is_not_a_did_webs_fails_as_did_resolution_names_it() {
    let world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let both = (Some(&files.did_json[..]), Some(&files.keri_cesr[..]));
    for text in [
        "",
        "example.com",
        "did:",
        "did:webs:",
        "did:webs:example.com",
        "DID:webs:example.com:x",
    ] {
        fails(text, both.0, both.1, Fault::InvalidDid, "");
    }
    fails(
        &format!("did:webs:example.com:{}x", did.aid()),
        both.0,
        both.1,
        Fault::InvalidDid,
        "",
    );
    for text in [did.web(), did.keri(), "did:key:z6Mk".to_string()] {
        fails(
            &text,
            both.0,
            both.1,
            Fault::MethodNotSupported,
            "did:webs:",
        );
    }
    for (query, why) in [
        ("?versionId=", "sequence number"),
        ("?versionId=01", "sequence number"),
        ("?versionId=1&versionId=1", "stated twice"),
        (
            "?versionTime=2026-01-01T00:00:00Z",
            "is not one a did:webs is resolved with",
        ),
        ("?versionId", "is not a parameter with a value"),
        ("#key", "no fragment"),
        ("?versionId=1#key", "no fragment"),
    ] {
        fails(
            &format!("{did}{query}"),
            both.0,
            both.1,
            Fault::InvalidDidUrl,
            why,
        );
    }
    for format in [
        "Ed25519VerificationKey2018",
        "multikey",
        "JsonWebKey2020",
        "publicKeyMultibase",
        "",
    ] {
        let asked = format!("{did}?transformKeys={format}");
        fails(
            &asked,
            both.0,
            both.1,
            Fault::FeatureNotSupported,
            "transformKeys",
        );
    }
}

#[test]
fn a_file_that_was_not_fetched_or_is_empty_fails() {
    let world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let why = "must both be fetched";
    fails(
        did.as_str(),
        None,
        Some(&files.keri_cesr),
        Fault::NotFound,
        why,
    );
    fails(
        did.as_str(),
        Some(&files.did_json),
        None,
        Fault::NotFound,
        why,
    );
    fails(did.as_str(), None, None, Fault::NotFound, why);
    fails(
        did.as_str(),
        Some(b""),
        Some(&files.keri_cesr),
        Fault::NotFound,
        why,
    );
    fails(
        did.as_str(),
        Some(&files.did_json),
        Some(b" \n"),
        Fault::NotFound,
        why,
    );
}

#[test]
fn a_stream_that_does_not_verify_fails() {
    let world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let refused = |stream: &[u8], why: &str| invalid(did.as_str(), &files.did_json, stream, why);
    let read = messages(&files.keri_cesr);

    // Not a stream, and a stream cut short.
    refused(b"not a stream", "");
    refused(&files.keri_cesr[..files.keri_cesr.len() - 10], "");
    refused(&files.keri_cesr[..200], "");

    // A signature of another key on the inception event.
    let mut forged = read.clone();
    forged[0].signatures = vec![signer(9).sign_indexed(&forged[0].event.raw, 0)];
    refused(&written(&forged), "");
    // No signature at all on an event.
    let mut unsigned = read.clone();
    unsigned[1].signatures.clear();
    refused(&written(&unsigned), "");

    // An event changed after it was signed: its digest no longer holds.
    let text = String::from_utf8(files.keri_cesr.clone()).unwrap();
    let changed = text.replacen(r#""kt":"1""#, r#""kt":"0""#, 1);
    assert_ne!(changed, text);
    refused(changed.as_bytes(), "");

    // The event that anchors the issuance is withheld: the registry event waits.
    let withheld: Vec<Message> = read
        .iter()
        .filter(|m| m.event.sn().ok() != Some(2) || m.event.ilk() != "ixn")
        .cloned()
        .collect();
    assert_eq!(withheld.len(), read.len() - 1);
    refused(&written(&withheld), "it waits");
    // An event in the middle is withheld: the one after it waits.
    let gap: Vec<Message> = read
        .iter()
        .filter(|m| m.event.sn().ok() != Some(1) || m.event.ilk() != "ixn")
        .cloned()
        .collect();
    refused(&written(&gap), "it waits");

    // The log of another identifier alone.
    let other = World::designated_as(signer(7));
    let theirs = other.publish();
    refused(&theirs.keri_cesr, "is not one of designated aliases by");
    let their_log: Vec<Message> = messages(&theirs.keri_cesr)
        .into_iter()
        .filter(|m| matches!(m.event.ilk(), "icp" | "ixn"))
        .collect();
    refused(&written(&their_log), "is not held");
    // With the log of this identifier, their credential is still not one of this identifier.
    let both = [&files.keri_cesr[..], &theirs.keri_cesr[..]].concat();
    refused(&both, "is not one of designated aliases by");
}

#[test]
fn a_message_that_is_no_part_of_the_stream_fails() {
    let world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    // A query, which no stream of this method has.
    let heading = openkeri::routed::Heading {
        sender: &world.s.pre,
        dt: T0,
        route: "logs",
    };
    let q = json!({ "i": world.s.pre }).as_object().unwrap().clone();
    let query = openkeri::routed::query(heading, "", q, openkeri::event::Format::V1).unwrap();
    let extra = Message::new(query, vec![]).encode_bytes().unwrap();
    let stream = [&files.keri_cesr[..], &extra[..]].concat();
    invalid(
        did.as_str(),
        &files.did_json,
        &stream,
        "is not part of a KERI event stream",
    );

    // A credential of another schema, issued by the identifier.
    let mut world = World::designated();
    let other = openkeri::acdc::credential(&openkeri::acdc::Terms {
        issuer: world.s.pre.clone(),
        schema: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao".into(),
        registry: Some(world.registry.clone()),
        dt: T0.into(),
        data: json!({ "LEI": "254900OPPU84GM83MG36" })
            .as_object()
            .unwrap()
            .clone(),
        ..Default::default()
    })
    .unwrap();
    world.issue(&other);
    // The publisher leaves it out.
    let files = world.publish();
    let read = messages(&files.keri_cesr);
    assert!(read
        .iter()
        .all(|m| m.event.said() != other.said() && m.event.pre() != other.said()));
    ok(world.s.did().as_str(), &files);
    // Put in by hand, it is refused.
    let signed = openkeri::acdc::Signed::new(other).encode().unwrap();
    let stream = [&files.keri_cesr[..], &signed[..]].concat();
    invalid(
        world.s.did().as_str(),
        &files.did_json,
        &stream,
        "is not one of designated aliases by",
    );
}

#[test]
fn a_fork_in_the_log_fails() {
    let mut world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    // A second event at the sequence number of the last, signed by the same key.
    let read = messages(&files.keri_cesr);
    let first = &read[1].event;
    let state_before = read[1].event.ked["p"].as_str().unwrap().to_string();
    let other = interact(
        &world.s.pre,
        1,
        &state_before,
        vec![seal(&world.s.pre, 0, first.said())],
    )
    .unwrap();
    assert_ne!(other.said(), first.said());
    let fork = Message::new(
        other.clone(),
        vec![world.s.now[0].sign_indexed(&other.raw, 0)],
    );
    let stream = [&files.keri_cesr[..], &fork.encode_bytes().unwrap()[..]].concat();
    invalid(did.as_str(), &files.did_json, &stream, "fork");
    // The same event twice is no fork.
    let twice = [&files.keri_cesr[..], &read[1].encode_bytes().unwrap()[..]].concat();
    ok(
        did.as_str(),
        &Published {
            keri_cesr: twice,
            ..files.clone()
        },
    );
    world.anchor(vec![]);
}

#[test]
fn a_witnessed_log_needs_its_receipts() {
    let mut world = World::witnessed();
    let ids = world.s.aliases();
    world.designate(&ids);
    let files = world.publish();
    let did = world.s.did();
    ok(did.as_str(), &files);
    // One receipt of the two that are needed, on the last event.
    let mut read = messages(&files.keri_cesr);
    let last = read.iter().rposition(|m| m.event.ilk() == "ixn").unwrap();
    assert_eq!(read[last].witness_signatures.len(), 3);
    read[last].witness_signatures.truncate(1);
    invalid(did.as_str(), &files.did_json, &written(&read), "it waits");
    // Two are enough.
    let mut read = messages(&files.keri_cesr);
    read[last].witness_signatures.truncate(2);
    ok(
        did.as_str(),
        &Published {
            keri_cesr: written(&read),
            ..files.clone()
        },
    );
}

#[test]
fn an_identifier_that_is_not_a_designated_alias_does_not_resolve() {
    // Nothing designated: nothing is published.
    let world = World::new();
    let error = publish(&world.s.did(), &world.controller())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("is not among the designated aliases"),
        "{error}"
    );

    // The did:webs without its did:web form: not published, and not resolved.
    let mut world = World::new();
    let did = world.s.did();
    world.designate(&[did.to_string()]);
    let error = publish(&did, &world.controller()).unwrap_err().to_string();
    assert!(error.contains("lacks did:web:example.com"), "{error}");
    // The did:web form alone.
    let mut world = World::new();
    world.designate(&[did.web()]);
    assert!(publish(&did, &world.controller()).is_err());

    // Another host: the files of example.com do not resolve other.example.
    let world = World::designated();
    let files = world.publish();
    let elsewhere = Did::new("other.example", None, &[], &world.s.pre).unwrap();
    invalid(
        elsewhere.as_str(),
        &files.did_json,
        &files.keri_cesr,
        "is not in a designated aliases credential",
    );
    // The same host with a port or a path, and the other spelling of a port's colon.
    for text in [
        format!("did:webs:example.com%3A443:{}", world.s.pre),
        format!("did:webs:example.com:path:{}", world.s.pre),
    ] {
        invalid(
            &text,
            &files.did_json,
            &files.keri_cesr,
            "is not in a designated aliases credential",
        );
    }
}

#[test]
fn a_revoked_designation_designates_nothing() {
    let mut world = World::new();
    let ids = world.s.aliases();
    let credential = world.designate(&ids);
    let before = world.publish();
    world.revoke(&credential);
    // The controller can no longer publish.
    let error = publish(&world.s.did(), &world.controller())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("is not among the designated aliases"),
        "{error}"
    );
    // A stream with the revocation, by hand, beside the old document.
    let mut world2 = World::new();
    let again = world2.designate(&ids);
    assert_eq!(again.said(), credential.said());
    let mut stream = before.keri_cesr.clone();
    let kel = world.s.log.read(&world.s.pre).unwrap().unwrap();
    let last = kel
        .messages()
        .last()
        .unwrap()
        .unwrap()
        .encode_bytes()
        .unwrap();
    stream.extend(last);
    for message in world
        .registries
        .replay(&world.registry, Some(credential.said()), &world.s.log)
        .unwrap()
    {
        if message.event.ilk() == "rev" {
            stream.extend(message.encode_bytes().unwrap());
        }
    }
    invalid(
        world.s.did().as_str(),
        &before.did_json,
        &stream,
        "is not in a designated aliases credential",
    );
    // The old files, without the revocation, still resolve: an old stream verifies.
    ok(world.s.did().as_str(), &before);
}

#[test]
fn two_designations_are_one_list_and_a_revoked_one_leaves_it() {
    let mut world = World::new();
    let did = world.s.did();
    let ids = world.s.aliases();
    let first = world.designate(&ids);
    let foo = Did::new("foo.example", Some(8443), &["a"], &world.s.pre).unwrap();
    // The second also names the did:keri of the identifier, which every document has already.
    let second = openkeri::acdc::credential(&openkeri::acdc::Terms {
        issuer: world.s.pre.clone(),
        schema: aliases::SCHEMA.into(),
        registry: Some(world.registry.clone()),
        dt: T1.into(),
        data: json!({ "ids": [foo.to_string(), foo.web(), did.keri()] })
            .as_object()
            .unwrap()
            .clone(),
        rules: first.sad.get("r").cloned(),
        ..Default::default()
    })
    .unwrap();
    world.issue(&second);
    let files = world.publish();
    let (document, metadata) = ok(did.as_str(), &files);
    // The lists are joined in the order of the credentials' digests.
    let mut order = vec![
        (first.said(), vec![did.web()]),
        (second.said(), vec![foo.to_string(), foo.web()]),
    ];
    order.sort();
    let mut expected: Vec<String> = order.into_iter().flat_map(|(_, ids)| ids).collect();
    expected.push(did.keri());
    assert_eq!(document["alsoKnownAs"], json!(expected));
    assert_eq!(metadata.equivalent, vec![foo.to_string()]);
    // The same stream resolves the other identifier, with the document published there.
    let there = publish(&foo, &world.controller()).unwrap();
    assert_eq!(there.keri_cesr, files.keri_cesr);
    let (document, metadata) = ok(foo.as_str(), &there);
    assert_eq!(document["id"], foo.as_str());
    assert_eq!(metadata.equivalent, vec![did.to_string()]);
    // The document of one is not the document of the other.
    invalid(
        foo.as_str(),
        &files.did_json,
        &files.keri_cesr,
        "is the document of",
    );

    // The second is revoked: published again, the first alone is left.
    world.revoke(&second);
    let after = world.publish();
    let (document, metadata) = ok(did.as_str(), &after);
    assert_eq!(document["alsoKnownAs"], json!([did.web(), did.keri()]));
    assert!(metadata.equivalent.is_empty());
    // The document from before, beside the stream of now, is refused.
    invalid(
        did.as_str(),
        &files.did_json,
        &after.keri_cesr,
        "is not the document the stream gives",
    );
    assert!(publish(&foo, &world.controller()).is_err());
}

#[test]
fn a_designation_that_is_not_what_its_schema_allows_is_refused() {
    let world = World::new();
    let (pre, registry) = (world.s.pre.clone(), world.registry.clone());
    let own = world.s.aliases();
    // What cannot be designated.
    let designate = |ids: &[String]| aliases::designate(&pre, &registry, ids, T0);
    for (ids, why) in [
        (vec![], "at least one"),
        (vec![own[0].clone(), own[0].clone()], "named twice"),
        (
            vec!["did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR".to_string()],
            "is not a did:webs or a did:web of",
        ),
        (
            vec![format!("did:keri:{pre}")],
            "is not a did:webs or a did:web of",
        ),
        (
            vec!["https://example.com".to_string()],
            "is not a did:webs or a did:web of",
        ),
    ] {
        let error = designate(&ids).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    }

    // A credential of the schema, issued, that is not what the schema allows.
    let make = |change: &dyn Fn(&mut openkeri::acdc::Terms)| {
        let mut terms = openkeri::acdc::Terms {
            issuer: pre.clone(),
            schema: aliases::SCHEMA.into(),
            registry: Some(registry.clone()),
            dt: T0.into(),
            data: json!({ "ids": own }).as_object().unwrap().clone(),
            rules: aliases::designate(&pre, &registry, &own, T0)
                .unwrap()
                .sad
                .get("r")
                .cloned(),
            ..Default::default()
        };
        change(&mut terms);
        openkeri::acdc::credential(&terms).unwrap()
    };
    let cases: Vec<(openkeri::acdc::Credential, &str)> = vec![
        (
            make(&|t| {
                t.data.insert("more".into(), json!(1));
            }),
            "attributes other than",
        ),
        (
            make(&|t| t.recipient = Some(pre.clone())),
            "attributes other than",
        ),
        (
            make(&|t| t.rules = Some(json!({ "d": "", "other": { "l": "Another rule." } }))),
            "rules section other than",
        ),
        (make(&|t| t.rules = None), "does not have the fields"),
        (
            make(&|t| t.data = json!({ "ids": "did:webs:x" }).as_object().unwrap().clone()),
            "not a list of texts",
        ),
        (
            make(&|t| t.data = json!({ "ids": [1] }).as_object().unwrap().clone()),
            "not a list of texts",
        ),
        (
            make(&|t| {
                t.data = json!({ "ids": ["did:example:1"] })
                    .as_object()
                    .unwrap()
                    .clone()
            }),
            "is not a did:webs or a did:web of",
        ),
        (
            make(&|t| t.edges = Some(json!({ "d": "" }))),
            "does not have the fields",
        ),
    ];
    for (credential, why) in cases {
        let mut world = World::designated();
        assert_eq!(world.s.pre, pre);
        world.issue(&credential);
        let error = publish(&world.s.did(), &world.controller())
            .unwrap_err()
            .to_string();
        assert!(error.contains(why), "{why}: {error}");
        // Not issued, the same credential is passed over.
        let mut world = World::designated();
        world.credentials.push(credential);
        ok(world.s.did().as_str(), &world.publish());
    }
    // The one made by `designate` is what the same terms make.
    let made = aliases::designate(&pre, &registry, &own, T0).unwrap();
    assert_eq!(made, make(&|_| {}));
}

#[test]
fn a_document_that_is_not_the_one_the_stream_gives_fails() {
    let world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let refused =
        |did_json: &[u8], why: &str| invalid(did.as_str(), did_json, &files.keri_cesr, why);
    refused(b"{", "did.json is not JSON");
    refused(b"[]", "id is not a did:web identifier");
    // The did:webs form, which is not what is published.
    let unpublished = serde_json::to_vec(&files.derived.document).unwrap();
    refused(&unpublished, "id is not a did:web identifier");
    let published: Value = serde_json::from_slice(&files.did_json).unwrap();
    let change = |f: &dyn Fn(&mut Value)| {
        let mut doc = published.clone();
        f(&mut doc);
        serde_json::to_vec(&doc).unwrap()
    };
    // A key of the host's own in the place of the controller's.
    let theirs = signer(66).public_key();
    refused(
        &change(&|d| {
            d["verificationMethod"][0]["publicKeyJwk"]["x"] =
                json!("evT4j6Yw3uHpwsw5NEmSR8-4x3S-BA-s6Thjd51oeOs")
        }),
        "/verificationMethod/0/publicKeyJwk/x",
    );
    refused(
        &change(&|d| d["verificationMethod"][0]["id"] = json!(format!("#{theirs}"))),
        "/verificationMethod/0/id",
    );
    // A method, a service, an alias or a field more.
    refused(
        &change(&|d| {
            let m = d["verificationMethod"][0].clone();
            d["verificationMethod"].as_array_mut().unwrap().push(m);
        }),
        "/verificationMethod' differ in length",
    );
    refused(
        &change(&|d| {
            d["service"] =
                json!([{ "id": "#x", "type": "agent", "serviceEndpoint": "https://evil.example/" }])
        }),
        "/service' differ in length",
    );
    refused(
        &change(&|d| {
            d["alsoKnownAs"]
                .as_array_mut()
                .unwrap()
                .push(json!("did:web:evil.example:x"))
        }),
        "/alsoKnownAs' differ in length",
    );
    refused(
        &change(&|d| d["keyAgreement"] = json!([])),
        "the fields at '' differ",
    );
    refused(
        &change(&|d| {
            d.as_object_mut().unwrap().remove("service");
        }),
        "the fields at '' differ",
    );
    refused(
        &change(&|d| d["authentication"] = json!([])),
        "/authentication' differ in length",
    );
    // The document of another identifier at the same host.
    refused(
        &change(&|d| d["controller"] = json!("did:web:evil.example:x")),
        "controller is not its id",
    );
    // The same document with its fields in another order is the same document.
    let mut reordered = serde_json::Map::new();
    for (name, value) in published.as_object().unwrap().iter().rev() {
        reordered.insert(name.clone(), value.clone());
    }
    let reordered = serde_json::to_vec(&Value::Object(reordered)).unwrap();
    ok(
        did.as_str(),
        &Published {
            did_json: reordered,
            ..files.clone()
        },
    );
}

#[test]
fn rotated_keys_need_the_document_published_again() {
    let mut world = World::designated();
    let before = world.publish();
    let did = world.s.did();
    world.s.rotate(false);
    let after = world.publish();
    assert_ne!(before.did_json, after.did_json);
    let (document, metadata) = ok(did.as_str(), &after);
    assert_eq!(
        document["verificationMethod"][0]["publicKeyJwk"]["kid"],
        world.s.now[0].public_key()
    );
    assert_eq!(metadata.version, 3);
    // The old document with the new stream, and the new document with the old stream.
    invalid(
        did.as_str(),
        &before.did_json,
        &after.keri_cesr,
        "is not the document the stream gives",
    );
    invalid(
        did.as_str(),
        &after.did_json,
        &before.keri_cesr,
        "is not the document the stream gives",
    );
    // The old files together still resolve, to the old document: a host can serve them.
    let (document, metadata) = ok(did.as_str(), &before);
    assert_eq!(metadata.version, 2);
    assert_ne!(
        document["verificationMethod"],
        after.derived.document["verificationMethod"]
    );
}

#[test]
fn a_version_is_the_document_as_it_stood_at_that_event() {
    let mut world = World::designated();
    let did = world.s.did();
    let first_key = world.s.now[0].public_key();
    world.s.rotate(false);
    let second_key = world.s.now[0].public_key();
    world.s.rotate(false);
    let files = world.publish();
    let at = |version: &str| ok(&format!("{did}?versionId={version}"), &files);

    // The last event is 4. Without a version, and with the last, the document is the same.
    let (now, metadata) = ok(did.as_str(), &files);
    assert_eq!((metadata.version, metadata.next_version), (4, None));
    let (document, metadata) = at("4");
    assert_eq!(document, now);
    assert_eq!((metadata.version, metadata.next_version), (4, None));

    // At 3, the keys of the first rotation, and 4 is next.
    let (document, metadata) = at("3");
    assert_eq!(
        document["verificationMethod"][0]["publicKeyJwk"]["kid"],
        second_key
    );
    assert_eq!((metadata.version, metadata.next_version), (3, Some(4)));
    assert_eq!(
        metadata.to_json(),
        json!({ "versionId": "3", "nextVersionId": "4", "equivalentId": [] })
    );
    // At 2, where the designation was issued, the first key.
    let (document, metadata) = at("2");
    assert_eq!(
        document["verificationMethod"][0]["publicKeyJwk"]["kid"],
        first_key
    );
    assert_eq!((metadata.version, metadata.next_version), (2, Some(3)));
    assert_eq!(document["id"], did.as_str());

    // Before the designation was issued, the identifier was no alias.
    for version in ["0", "1"] {
        invalid(
            &format!("{did}?versionId={version}"),
            &files.did_json,
            &files.keri_cesr,
            "is not in a designated aliases credential",
        );
    }
    // Past the end of the stream.
    for version in ["5", "a", "ffffffffffffffffffffffffffffffff"] {
        let asked = format!("{did}?versionId={version}");
        fails(
            &asked,
            Some(&files.did_json),
            Some(&files.keri_cesr),
            Fault::NotFound,
            "the stream has no event",
        );
    }
    // A version does not excuse the files: a wrong document fails at every version.
    let other = World::designated_as(signer(7)).publish();
    for version in ["2", "3", "4"] {
        invalid(
            &format!("{did}?versionId={version}"),
            &other.did_json,
            &files.keri_cesr,
            "",
        );
    }
}

#[test]
fn a_version_before_a_revocation_has_the_aliases_of_then() {
    let mut world = World::new();
    let did = world.s.did();
    let ids = world.s.aliases();
    let foo = Did::new("foo.example", None, &[], &world.s.pre).unwrap();
    // 2: both hosts. 3: example.com alone. 4: the first is revoked.
    let first = world.designate(&[ids[0].clone(), ids[1].clone(), foo.to_string(), foo.web()]);
    world.designate_at(&ids, T1);
    world.revoke(&first);
    let files = world.publish();
    let (document, metadata) = ok(did.as_str(), &files);
    assert_eq!(document["alsoKnownAs"], json!([did.web(), did.keri()]));
    assert_eq!(metadata.version, 4);
    let (document, metadata) = ok(&format!("{did}?versionId=3"), &files);
    assert_eq!(document["alsoKnownAs"].as_array().unwrap().len(), 4);
    assert_eq!(metadata.equivalent, vec![foo.to_string()]);
    assert_eq!(metadata.next_version, Some(4));
    // The other host is not resolved now, whatever version is asked for.
    let there_then = {
        let mut then = World::new();
        then.designate(&[ids[0].clone(), ids[1].clone(), foo.to_string(), foo.web()]);
        publish(&foo, &then.controller()).unwrap()
    };
    for asked in [
        foo.to_string(),
        format!("{foo}?versionId=3"),
        format!("{foo}?versionId=2"),
    ] {
        invalid(
            &asked,
            &there_then.did_json,
            &files.keri_cesr,
            "is not in a designated aliases credential",
        );
    }
}

#[test]
fn the_keys_come_in_the_form_asked_for() {
    let mut world = World::designated();
    world.s.rotate(false);
    let files = world.publish();
    let did = world.s.did();
    for asked in [
        format!("{did}?transformKeys=CesrKey"),
        format!("{did}?versionId=2&transformKeys=CesrKey"),
    ] {
        let (document, _) = ok(&asked, &files);
        let method = &document["verificationMethod"][0];
        assert_eq!(method["type"], "CesrKey");
        assert_eq!(
            format!("#{}", method["publicKeyCesr"].as_str().unwrap()),
            method["id"].as_str().unwrap()
        );
        assert!(method.get("publicKeyJwk").is_none());
    }
    let (document, _) = ok(&format!("{did}?transformKeys=JsonWebKey"), &files);
    assert_eq!(document, files.derived.document);
    // The two forms of Controlled Identifiers and of the EdDSA suite, now and at a version.
    for format in ["Multikey", "Ed25519VerificationKey2020"] {
        for version in ["", "&versionId=2"] {
            let (document, _) = ok(&format!("{did}?transformKeys={format}{version}"), &files);
            let method = &document["verificationMethod"][0];
            assert_eq!(method["type"], format);
            assert!(method["publicKeyMultibase"]
                .as_str()
                .unwrap()
                .starts_with("z6Mk"));
            assert_eq!(document["authentication"][0], method["id"]);
        }
    }
}

/// A form that the keys of the document do not have is a feature that is not supported, and
/// not a fault of the files.
#[test]
fn a_key_format_the_keys_do_not_have_is_not_supported() {
    use openkeri::keys::Algorithm;
    let mut world = World::designated_as(signer_of(Algorithm::Secp256k1, 5));
    let files = world.publish();
    let did = world.s.did();
    let (document, _) = ok(&format!("{did}?transformKeys=Multikey"), &files);
    assert!(document["verificationMethod"][0]["publicKeyMultibase"]
        .as_str()
        .unwrap()
        .starts_with("zQ3s"));
    let asked = format!("{did}?transformKeys=Ed25519VerificationKey2020");
    let both = (Some(&files.did_json[..]), Some(&files.keri_cesr[..]));
    fails(
        &asked,
        both.0,
        both.1,
        Fault::FeatureNotSupported,
        "an Ed25519 key alone",
    );
    fails(
        &format!("{asked}&versionId=2"),
        both.0,
        both.1,
        Fault::FeatureNotSupported,
        "an Ed25519 key alone",
    );
    // The files themselves are sound.
    ok(did.as_str(), &files);
    world.anchor(vec![]);
}

#[test]
fn a_delegated_identifier_resolves_with_its_delegators_log() {
    let (mut world, delegator) = World::delegated();
    let ids = world.s.aliases();
    world.designate(&ids);
    let did = world.s.did();
    let oobi = format!("https://delegator.example/oobi/{delegator}");
    let controller = Controller {
        delegator_oobi: Some(&oobi),
        ..world.controller()
    };
    let files = publish(&did, &controller).unwrap();
    let (document, _) = ok(did.as_str(), &files);
    assert_eq!(document["service"][0]["type"], "DelegatorOOBI");
    assert_eq!(document["service"][0]["serviceEndpoint"], oobi);
    // The stream begins with the delegator's log.
    let read = messages(&files.keri_cesr);
    assert_eq!(read[0].event.pre(), delegator);
    // Without it the delegated inception cannot be verified.
    let alone: Vec<Message> = read
        .iter()
        .filter(|m| m.event.pre() != delegator)
        .cloned()
        .collect();
    invalid(did.as_str(), &files.did_json, &written(&alone), "");
    // Without an introduction, nothing is published.
    assert!(publish(&did, &world.controller()).is_err());
    // An introduction to someone else in did.json is refused by its rule.
    let mut published: Value = serde_json::from_slice(&files.did_json).unwrap();
    published["service"][0]["serviceEndpoint"] =
        json!(format!("https://evil.example/oobi/{}", world.s.pre));
    invalid(
        did.as_str(),
        &serde_json::to_vec(&published).unwrap(),
        &files.keri_cesr,
        "is not an introduction to the delegator",
    );
    // Another introduction to the same delegator is not the one that was published... and is
    // accepted: the stream cannot state which URL, so the document's own is held to the rule.
    published["service"][0]["serviceEndpoint"] =
        json!(format!("https://mirror.example/oobi/{delegator}"));
    let moved = Published {
        did_json: serde_json::to_vec(&published).unwrap(),
        ..files.clone()
    };
    let (document, _) = ok(did.as_str(), &moved);
    assert_eq!(
        document["service"][0]["serviceEndpoint"],
        format!("https://mirror.example/oobi/{delegator}")
    );
    // No delegator service at all in did.json.
    published["service"] = json!([]);
    invalid(
        did.as_str(),
        &serde_json::to_vec(&published).unwrap(),
        &files.keri_cesr,
        "None was given",
    );
}

/// With no introduction given, the publisher makes the delegator's service by the rule, and
/// the stream has the location that the delegator's witness signed. A resolver holds the
/// service in `did.json` to that location.
#[test]
fn the_delegators_service_is_made_and_held_by_the_rule() {
    let (mut world, delegator, witnesses) = World::delegated_by_witnessed();
    let ids = world.s.aliases();
    world.designate(&ids);
    let did = world.s.did();
    // No location held: nothing to make the service from.
    let error = publish(&did, &world.controller()).unwrap_err().to_string();
    assert!(
        error.contains("no witness of the delegator has a signed location"),
        "{error}"
    );
    world.anchor(vec![]);
    let log = world.s.log.clone();
    location(
        &mut world.endpoints,
        &log,
        &witnesses[1],
        "https",
        "https://w2.example/",
        "2026-01-01T00:00:00.000000+00:00",
    );
    let files = publish(&did, &world.controller()).unwrap();
    let (document, _) = ok(did.as_str(), &files);
    let w2 = witnesses[1].public_key();
    let by_rule = format!("https://w2.example/oobi/{delegator}/witness/{w2}");
    assert_eq!(
        document["service"],
        json!([{
            "id": world.s.said, "type": "DelegatorOOBI", "serviceEndpoint": by_rule,
        }])
    );
    // The stream has the witness's signed location, though it is no witness of the identifier.
    let read = messages(&files.keri_cesr);
    assert!(read
        .iter()
        .any(|m| m.event.ilk() == "rpy" && m.event.ked["a"]["eid"] == w2.as_str()));
    // The same service at another host, in did.json: the witness did not sign for it.
    let mut published: Value = serde_json::from_slice(&files.did_json).unwrap();
    published["service"][0]["serviceEndpoint"] = json!(format!(
        "https://evil.example/oobi/{delegator}/witness/{w2}"
    ));
    invalid(
        did.as_str(),
        &serde_json::to_vec(&published).unwrap(),
        &files.keri_cesr,
        "is not at a location that the witness",
    );
    // A witness of nobody.
    published["service"][0]["serviceEndpoint"] = json!(format!(
        "https://w2.example/oobi/{delegator}/witness/{}",
        witness(77).public_key()
    ));
    invalid(
        did.as_str(),
        &serde_json::to_vec(&published).unwrap(),
        &files.keri_cesr,
        "is not a witness of the delegator",
    );
    // An earlier version has the same service.
    let (then, _) = ok(&format!("{did}?versionId=2"), &files);
    assert_eq!(then["service"][0]["serviceEndpoint"], by_rule);
}

#[test]
fn services_resolve_with_the_replies_behind_them() {
    let mut world = World::witnessed();
    let agent = witness(71);
    location(
        &mut world.endpoints,
        &world.s.log,
        &world.witnesses[0],
        "https",
        "https://w1.example/",
        T0,
    );
    location(
        &mut world.endpoints,
        &world.s.log,
        &agent,
        "https",
        "https://agent.example/",
        T0,
    );
    role(
        &mut world.endpoints,
        &world.s,
        "agent",
        &agent.public_key(),
        true,
        T0,
    );
    let ids = world.s.aliases();
    world.designate(&ids);
    let files = world.publish();
    let did = world.s.did();
    let (document, _) = ok(did.as_str(), &files);
    let types: Vec<&str> = document["service"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["witness", "agent"]);
    // Without the replies, the stream gives a document with no services, which is not did.json.
    let bare: Vec<Message> = messages(&files.keri_cesr)
        .into_iter()
        .filter(|m| m.event.ilk() != "rpy")
        .collect();
    invalid(
        did.as_str(),
        &files.did_json,
        &written(&bare),
        "/service' differ in length",
    );
    // A reply whose signature is another key's.
    let mut forged = messages(&files.keri_cesr);
    let at = forged.iter().position(|m| m.event.ilk() == "rpy").unwrap();
    let raw = forged[at].event.raw.clone();
    forged[at].receipts[0].1 = signer(9).sign(&raw);
    invalid(did.as_str(), &files.did_json, &written(&forged), "");
}

/// Without any one of its messages the stream no longer proves the published document.
#[test]
fn every_message_of_the_stream_is_needed() {
    let mut world = World::witnessed();
    let agent = witness(71);
    location(
        &mut world.endpoints,
        &world.s.log,
        &world.witnesses[0],
        "https",
        "https://w1.example/",
        T0,
    );
    location(
        &mut world.endpoints,
        &world.s.log,
        &agent,
        "https",
        "https://agent.example/",
        T0,
    );
    role(
        &mut world.endpoints,
        &world.s,
        "agent",
        &agent.public_key(),
        true,
        T0,
    );
    let ids = world.s.aliases();
    world.designate(&ids);
    let files = world.publish();
    let did = world.s.did();
    ok(did.as_str(), &files);
    let read = messages(&files.keri_cesr);
    assert_eq!(read.len(), 9);
    for leave_out in 0..read.len() {
        let mut rest = read.clone();
        rest.remove(leave_out);
        invalid(did.as_str(), &files.did_json, &written(&rest), "");
    }
    // In another order the same messages prove the same document.
    let mut reversed = read.clone();
    reversed.reverse();
    let (document, _) = ok(
        did.as_str(),
        &Published {
            keri_cesr: written(&reversed),
            ..files.clone()
        },
    );
    assert_eq!(document, files.derived.document);
}

/// Of two streams of one identifier, the smaller is a prefix of the larger. A stream from
/// another address with another event at a sequence number is a fork, and the resolution
/// fails though the two files of the identifier asked for agree with each other.
#[test]
fn two_streams_of_one_identifier_must_agree() {
    use openkeri_webs::{resolve_with, Elsewhere};
    let mut world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let before = world.s.state();
    world.anchor(vec![]);
    let later = world.publish();
    let with = |files: &Published, streams: &[&[u8]]| {
        resolve_with(
            did.as_str(),
            Some(&files.did_json),
            Some(&files.keri_cesr),
            &Elsewhere {
                streams,
                notices: &[],
            },
        )
    };
    // The same stream, a longer one and a shorter one: each agrees.
    for (files, other) in [(&files, &files), (&files, &later), (&later, &files)] {
        let resolution = with(files, &[&other.keri_cesr]);
        assert_eq!(resolution.error, None);
        assert_eq!(
            resolution,
            resolve(did.as_str(), Some(&files.did_json), Some(&files.keri_cesr))
        );
    }
    // Another event after the one the first stream ends with, signed by the same key: a
    // stream that verifies by itself and is another history.
    let other = interact(
        &world.s.pre,
        before.sn + 1,
        &before.said,
        vec![seal(&world.s.pre, 0, &before.said)],
    )
    .unwrap();
    let fork = Message::new(
        other.clone(),
        vec![world.s.now[0].sign_indexed(&other.raw, 0)],
    );
    let mut theirs: Vec<Message> = messages(&files.keri_cesr)
        .into_iter()
        .filter(|m| m.event.pre() == world.s.pre && matches!(m.event.ilk(), "icp" | "ixn" | "rot"))
        .collect();
    theirs.push(fork);
    let forked = written(&theirs);
    assert!(openkeri_webs::stream::read(&forked, &world.s.pre, None).is_ok());
    // The first stream ends before the fork and agrees with both.
    assert_eq!(with(&files, &[&forked]).error, None);
    let resolution = with(&later, &[&files.keri_cesr, &forked]);
    assert_eq!(resolution.fault(), Some(Fault::InvalidDidDocument));
    let why = &resolution.error.as_ref().unwrap().1;
    assert!(
        why.contains(&format!(
            "diverge at sequence number {} of {}",
            before.sn + 1,
            world.s.pre
        )),
        "{why}"
    );
    assert_eq!(resolution.document, None);
    // What does not verify, and the stream of another identifier, are no history of this one.
    let stranger = World::designated().publish();
    assert_eq!(
        with(&later, &[b"not a stream", &forked[..forked.len() - 9]]).error,
        None
    );
    let _ = stranger;
    // A resolution that fails without the other streams fails the same way with them.
    let failed = resolve_with(
        did.as_str(),
        None,
        Some(&later.keri_cesr),
        &Elsewhere::default(),
    );
    assert_eq!(failed.fault(), Some(Fault::NotFound));
}

/// A key state notice from a watcher names the last event the watcher holds. Another event at
/// a sequence number the stream has is a fork.
#[test]
fn a_watchers_notice_of_another_history_is_a_fork() {
    use openkeri::notice::Notice;
    use openkeri_webs::{resolve_with, Elsewhere};
    let mut world = World::designated();
    world.anchor(vec![]);
    let earlier = Notice::of(
        &world.s.log.kel(&world.s.pre).unwrap(),
        "2026-01-01T00:00:00.000000+00:00",
    )
    .unwrap();
    world.anchor(vec![]);
    let files = world.publish();
    let did = world.s.did();
    let now = Notice::of(
        &world.s.log.kel(&world.s.pre).unwrap(),
        "2026-01-01T00:00:00.000000+00:00",
    )
    .unwrap();
    let with = |notices: &[Notice]| {
        resolve_with(
            did.as_str(),
            Some(&files.did_json),
            Some(&files.keri_cesr),
            &Elsewhere {
                streams: &[],
                notices,
            },
        )
    };
    // A watcher at the same event, and one that is behind.
    assert_eq!(with(&[now.clone(), earlier.clone()]).error, None);
    // A watcher that is ahead, whose event follows the last of the stream.
    let ahead = Notice {
        sn: now.sn + 1,
        prior: now.said.clone(),
        said: earlier.said.clone(),
        ..now.clone()
    };
    assert_eq!(with(std::slice::from_ref(&ahead)).error, None);
    // Far ahead: nothing of it is in the stream to compare.
    assert_eq!(
        with(&[Notice {
            sn: now.sn + 5,
            ..ahead.clone()
        }])
        .error,
        None
    );
    for (notice, at) in [
        // Another event at the last sequence number, at an earlier one, and before the one
        // the watcher is ahead by.
        (
            Notice {
                said: earlier.said.clone(),
                ..now.clone()
            },
            now.sn,
        ),
        (
            Notice {
                said: now.said.clone(),
                ..earlier.clone()
            },
            earlier.sn,
        ),
        (
            Notice {
                prior: now.said.clone(),
                ..now.clone()
            },
            now.sn - 1,
        ),
        (
            Notice {
                prior: earlier.said.clone(),
                ..ahead.clone()
            },
            now.sn,
        ),
    ] {
        let resolution = with(&[now.clone(), notice]);
        assert_eq!(resolution.fault(), Some(Fault::InvalidDidDocument));
        let why = &resolution.error.as_ref().unwrap().1;
        assert!(
            why.contains(&format!(
                "a watcher holds another event at sequence number {at} of"
            )),
            "{why}"
        );
    }
    // A notice of another identifier is not one of this stream.
    let other = World::designated();
    let theirs = Notice::of(
        &other.s.log.kel(&other.s.pre).unwrap(),
        "2026-01-01T00:00:00.000000+00:00",
    )
    .unwrap();
    let resolution = with(&[Notice {
        pre: theirs.said.clone(),
        ..theirs
    }]);
    assert!(resolution
        .error
        .as_ref()
        .unwrap()
        .1
        .contains("the key state notice is of"));
}

/// A resolution that followed a redirect names the identifier it went to in its metadata.
#[test]
fn a_redirect_is_noted_in_the_resolution_metadata() {
    let mut world = World::designated();
    let files = world.publish();
    let did = world.s.did();
    let mut resolution = resolve(did.as_str(), Some(&files.did_json), Some(&files.keri_cesr));
    assert_eq!(resolution.redirect, None);
    assert!(resolution.to_json()["didResolutionMetadata"]
        .get("redirect")
        .is_none());
    resolution.redirect = Some(did.to_string());
    assert_eq!(
        resolution.to_json()["didResolutionMetadata"],
        json!({
            "contentType": "application/did+json", "redirect": did.as_str(),
        })
    );
    world.anchor(vec![]);
}

/// Deactivation: the identifier rotates to no next keys, and the two files are made again from
/// the stream and published in place of the old ones. They resolve, with `deactivated` in the
/// metadata, and the files of before the rotation no longer agree with the new stream.
#[test]
fn a_deactivated_identifier_is_published_in_its_final_state() {
    let mut world = World::designated();
    let before = world.publish();
    let did = world.s.did();
    world.s.rotate(true);
    let after = world.publish();
    let (document, metadata) = ok(did.as_str(), &after);
    assert!(metadata.deactivated);
    assert_eq!(metadata.to_json()["deactivated"], true);
    assert_eq!(metadata.version, world.s.state().sn);
    // The last keys are still listed: they verify what was signed before.
    assert_eq!(
        document["verificationMethod"][0]["id"],
        format!("#{}", world.s.now[0].public_key())
    );
    let published: Value = serde_json::from_slice(&after.did_json).unwrap();
    assert_eq!(openkeri_webs::to_webs(&published).unwrap(), document);
    // The version before is the document that was not deactivated.
    let (_, then) = ok(&format!("{did}?versionId={}", metadata.version - 1), &after);
    assert!(!then.deactivated);
    // The old document beside the new stream does not resolve.
    invalid(
        did.as_str(),
        &before.did_json,
        &after.keri_cesr,
        "did.json is not the document the stream gives",
    );
}
