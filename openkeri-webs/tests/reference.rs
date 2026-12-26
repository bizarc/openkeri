//! The files the reference implementation makes, read by this crate. Run in CI by the
//! `did-webs-reference` job, which has `tools/webs/reference_exchange.py make` write them:
//! the tests here are ignored without them.
//!
//! The reference (did-webs-resolver 0.3.7) is behind the specification: its document has no
//! `controller`, `authentication` or `assertionMethod`, no `did:keri` alias, and lists every
//! designated alias as the credential has it. So its `keri.cesr` is read and verified here,
//! and its `did.json` is held to the document this crate derives, with those differences and
//! no other.

use openkeri_webs::{aliases, publish, resolve, stream, Controller, Did, Fault};
use serde_json::Value;
use std::path::PathBuf;

fn made() -> PathBuf {
    let dir = std::env::var("OPENKERI_WEBS_REFERENCE")
        .expect("OPENKERI_WEBS_REFERENCE names the directory the reference wrote to");
    PathBuf::from(dir)
}

#[test]
#[ignore = "needs the files the reference implementation makes"]
fn this_crate_reads_what_the_reference_writes() {
    let dir = made();
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let did = Did::parse(String::from_utf8(read("did.txt")).unwrap().trim()).unwrap();
    let ids: Vec<String> = serde_json::from_slice(&read("ids.json")).unwrap();
    let (did_json, keri_cesr) = (read("did.json"), read("keri.cesr"));

    // Every message of keripy's stream verifies and is taken in, with nothing left over.
    let verified = stream::read(&keri_cesr, did.aid(), None).unwrap();
    let kel = verified.log.read(did.aid()).unwrap().unwrap();
    // Inception, the registry, the issuance and a rotation.
    assert_eq!(kel.state().unwrap().sn, 3);
    assert!(!kel.is_duplicitous());

    // The credential in it designates what the reference designated.
    let designated = aliases::designated(
        did.aid(),
        &verified.credentials,
        &verified.log,
        &verified.registries,
    )
    .unwrap();
    assert_eq!(designated, ids);

    // The document this crate derives from the reference's stream.
    let controller = Controller {
        log: &verified.log,
        endpoints: &verified.endpoints,
        registries: &verified.registries,
        credentials: &verified.credentials,
        delegator_oobi: None,
    };
    let ours = publish(&did, &controller).unwrap();
    let mut ours_web: Value = serde_json::from_slice(&ours.did_json).unwrap();
    let theirs: Value = serde_json::from_slice(&did_json).unwrap();
    println!("the reference's did.json: {theirs}");
    println!("this crate's did.json:    {ours_web}");

    // The known differences, taken out of this crate's document: what is left is the
    // reference's.
    let fields = ours_web.as_object_mut().unwrap();
    assert_eq!(fields.remove("controller").unwrap(), did.web());
    assert!(fields.remove("authentication").is_some());
    assert!(fields.remove("assertionMethod").is_some());
    let aliases_of = |document: &Value, without: &str| {
        let mut list: Vec<String> = document["alsoKnownAs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().to_string())
            .filter(|a| a != without)
            .collect();
        list.sort();
        list
    };
    // This crate's published form lists the did:webs and the did:keri and not its own id;
    // the reference's lists every id of the credential, its own among them.
    let (ours_aliases, theirs_aliases) = (
        aliases_of(&ours_web, &did.keri()),
        aliases_of(&theirs, &did.web()),
    );
    assert_eq!(ours_aliases, theirs_aliases);
    let mut theirs_rest = theirs.clone();
    theirs_rest.as_object_mut().unwrap().remove("alsoKnownAs");
    ours_web.as_object_mut().unwrap().remove("alsoKnownAs");
    assert_eq!(
        ours_web, theirs_rest,
        "the documents differ beyond the known differences"
    );

    // So the reference's did.json is refused, and this crate's resolves with its stream.
    let refused = resolve(did.as_str(), Some(&did_json), Some(&keri_cesr));
    assert_eq!(
        refused.fault(),
        Some(Fault::InvalidDidDocument),
        "{:?}",
        refused.error
    );
    let resolved = resolve(did.as_str(), Some(&ours.did_json), Some(&keri_cesr));
    assert_eq!(resolved.error, None);
    assert_eq!(resolved.metadata.unwrap().version, 3);
    // An earlier version, from keripy's events.
    let earlier = resolve(
        &format!("{did}?versionId=2"),
        Some(&ours.did_json),
        Some(&keri_cesr),
    );
    assert_eq!(earlier.error, None);
    assert_ne!(
        earlier.document.unwrap()["verificationMethod"],
        resolved.document.unwrap()["verificationMethod"]
    );
}
