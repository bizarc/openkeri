//! The designated aliases credential: its schema and its rules by their digests, and what the
//! reference implementation publishes of it.

mod common;

use common::*;
use openkeri::acdc::Credential;
use openkeri::tel::Status;
use openkeri_webs::aliases::{self, designate, designated, RULES, SCHEMA};
use serde_json::{json, Value};

/// The bundled schema is the one whose digest every designated aliases credential names: the
/// digest of the schema with `$id` as the field that holds it.
#[test]
fn the_bundled_schema_has_the_digest_of_the_specification() {
    let schema: Value = serde_json::from_str(aliases::schema()).unwrap();
    assert_eq!(schema["$id"], SCHEMA);
    let again = openkeri::schema::saidify(schema.as_object().unwrap()).unwrap();
    assert_eq!(again["$id"], SCHEMA);
    openkeri::schema::check(schema.as_object().unwrap()).unwrap();
    assert_eq!(
        schema["credentialType"],
        "DesignatedAliasesPublicAttestation"
    );
    // The schema requires the attributes d, dt and ids, and allows no other.
    let attributes = &schema["properties"]["a"]["oneOf"][1];
    assert_eq!(attributes["required"], json!(["d", "dt", "ids"]));
    assert_eq!(attributes["additionalProperties"], false);
}

/// The example credential in the reference implementation's repository
/// (`docker/scripts/example-acdc-and-data/desig-aliases-public.json`). Its rules section has
/// the digest this crate writes, and a credential made from its terms has its size and its
/// fields. Its attribute digest and its own digest are not those of its content: the file was
/// changed by hand after it was made.
#[test]
fn the_example_of_the_reference_implementation() {
    let example: Value =
        serde_json::from_str(include_str!("vectors/reference-designated-aliases.json")).unwrap();
    let ids: Vec<String> = example["a"]["ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap().to_string())
        .collect();
    let made = designate(
        example["i"].as_str().unwrap(),
        example["ri"].as_str().unwrap(),
        &ids,
        example["a"]["dt"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(made.sad["v"], example["v"]);
    assert_eq!(made.sad["v"], "ACDC10JSON000514_");
    assert_eq!(made.sad["s"], SCHEMA);
    assert_eq!(made.sad["r"], example["r"]);
    assert_eq!(made.sad["r"]["d"], RULES);
    // Field for field the example, but for the two digests.
    let mut ours = Value::Object(made.sad.clone());
    for digest in ["/d", "/a/d"] {
        assert_ne!(ours.pointer(digest), example.pointer(digest));
        *ours.pointer_mut(digest).unwrap() = example.pointer(digest).unwrap().clone();
    }
    assert_eq!(
        serde_json::to_string(&ours).unwrap(),
        serde_json::to_string(&example).unwrap()
    );
    // The example as it is printed is refused: its digests do not hold.
    assert!(Credential::parse(&serde_json::to_string(&example).unwrap()).is_err());
}

/// A credential that `designate` makes validates against the bundled schema, and the ones the
/// reader refuses for their form do not.
#[test]
fn the_reader_and_the_schema_agree() {
    let world = World::new();
    let schema: Value = serde_json::from_str(aliases::schema()).unwrap();
    let schema = schema.as_object().unwrap();
    // The failures of a credential against the schema: none where it validates.
    let validate = |credential: &Credential| {
        openkeri::schema::validate(schema, credential, &|_| None).unwrap()
    };
    let made = designate(&world.s.pre, &world.registry, &world.s.aliases(), T0).unwrap();
    assert_eq!(validate(&made), Vec::<String>::new());
    let terms = |change: &dyn Fn(&mut openkeri::acdc::Terms)| {
        let mut terms = openkeri::acdc::Terms {
            issuer: world.s.pre.clone(),
            schema: SCHEMA.into(),
            registry: Some(world.registry.clone()),
            dt: T0.into(),
            data: json!({ "ids": world.s.aliases() })
                .as_object()
                .unwrap()
                .clone(),
            rules: made.sad.get("r").cloned(),
            ..Default::default()
        };
        change(&mut terms);
        openkeri::acdc::credential(&terms).unwrap()
    };
    assert!(validate(&terms(&|_| {})).is_empty());
    for bad in [
        terms(&|t| {
            t.data.insert("more".into(), json!(1));
        }),
        terms(&|t| t.recipient = Some(world.s.pre.clone())),
        terms(&|t| t.data = json!({ "ids": "did:webs:x" }).as_object().unwrap().clone()),
        terms(&|t| t.data = json!({ "ids": [1] }).as_object().unwrap().clone()),
    ] {
        assert!(!validate(&bad).is_empty());
    }
}

#[test]
fn only_an_issued_designation_of_the_identifier_counts() {
    let mut world = World::new();
    let ids = world.s.aliases();
    let list = |world: &World| {
        designated(
            &world.s.pre,
            &world.credentials,
            &world.s.log,
            &world.registries,
        )
        .unwrap()
    };
    assert!(list(&world).is_empty());
    // Made and not issued.
    let made = designate(&world.s.pre, &world.registry, &ids, T0).unwrap();
    world.credentials.push(made.clone());
    assert_eq!(
        world
            .registries
            .status(&world.registry, made.said())
            .unwrap(),
        Status::NotIssued
    );
    assert!(list(&world).is_empty());
    // Issued.
    world.credentials.clear();
    world.issue(&made);
    assert_eq!(list(&world), ids);
    // Held twice, it is counted once.
    world.credentials.push(made.clone());
    assert_eq!(list(&world), ids);
    // The designation of another identifier is not this identifier's.
    let other = World::designated_as(signer(7));
    assert!(designated(
        &world.s.pre,
        &other.credentials,
        &other.s.log,
        &other.registries
    )
    .unwrap()
    .is_empty());
    // Revoked.
    world.revoke(&made);
    assert!(list(&world).is_empty());
}

/// A designation in a registry of another identifier is not a designation: the registry must
/// be the issuer's.
#[test]
fn a_designation_in_another_identifiers_registry_is_refused() {
    let mut world = World::new();
    let mut other = World::designated_as(signer(7));
    // The other identifier issues, in its registry, a credential that names this identifier
    // as its issuer.
    let forged = designate(&world.s.pre, &other.registry, &world.s.aliases(), T0).unwrap();
    other.issue(&forged);
    // This identifier holds the other's log and registry too.
    for message in other.s.log.read(&other.s.pre).unwrap().unwrap().messages() {
        world.s.log.process(message.unwrap().into_owned()).unwrap();
    }
    for message in other
        .registries
        .replay(&other.registry, None, &other.s.log)
        .unwrap()
    {
        world.registries.receive(message, &world.s.log).unwrap();
    }
    assert!(matches!(
        world
            .registries
            .status(&other.registry, forged.said())
            .unwrap(),
        Status::Issued { .. }
    ));
    let error = designated(&world.s.pre, &[forged], &world.s.log, &world.registries)
        .unwrap_err()
        .to_string();
    assert!(error.contains("does not verify"), "{error}");
}
