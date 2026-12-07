// Chapter 7: issue a credential against a schema. The schema holds its own
// digest, the credential names the schema by that digest, and the issuer
// vouches for the credential with a seal in its log.

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::said::Sad;
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::tel::Registries;
use openkeri::verify::{credential_with, Held};
use serde_json::{json, Value};

const DT: &str = "2027-03-15T00:00:00.000000+00:00";

fn signed(event: &Event, signer: &Signer) -> Message {
    Message::new(event.clone(), vec![signer.sign_indexed(&event.raw, 0)])
}

fn map(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

/// A course completion from this issuer, with this grade.
fn completion(issuer: &str, schema: &str, grade: i64) -> openkeri::Result<Credential> {
    credential(&Terms {
        issuer: issuer.to_string(),
        schema: schema.to_string(),
        dt: DT.to_string(),
        data: map(json!({ "course": "Key management", "grade": grade })),
        ..Terms::default()
    })
}

fn main() -> openkeri::Result<()> {
    let first = Signer::from_seed(&[1; 32], true);
    let second = Signer::from_seed(&[2; 32], true);
    let icp = incept(&Inception::single(
        &first.public_key(),
        &key_digest(&second.public_key()),
    ))?;
    let mut log = Log::new();
    log.process(signed(&icp, &first))?;

    // The schema: a JSON Schema whose `$id` is its own digest. It describes
    // the whole credential: the top-level fields, then the attributes.
    let course = schema::saidify(&map(json!({
        "$id": "",
        "$schema": schema::DIALECT,
        "title": "Course completion",
        "type": "object",
        "required": ["v", "d", "i", "s", "a"],
        "properties": {
            "v": { "type": "string" },
            "d": { "type": "string" },
            "i": { "type": "string" },
            "s": { "type": "string" },
            "a": {
                "type": "object",
                "required": ["d", "dt", "course", "grade"],
                "properties": {
                    "d": { "type": "string" },
                    "dt": { "type": "string", "format": "date-time" },
                    "course": { "type": "string" },
                    "grade": { "type": "integer", "minimum": 0, "maximum": 100 }
                },
                "additionalProperties": false
            }
        },
        "additionalProperties": false
    })))?;
    schema::check(&course)?;
    let course_said = schema::said(&course)?.to_string();
    println!("the schema's digest      {course_said}");

    // The credential names its issuer and its schema. It holds no signature.
    let made = completion(icp.pre(), &course_said, 86)?;
    println!("the credential's digest  {}", made.said());
    println!(
        "its fields               {:?}",
        made.sad.keys().collect::<Vec<_>>()
    );
    println!(
        "its attributes           {:?}",
        made.attributes()
            .expect("in full")
            .keys()
            .collect::<Vec<_>>()
    );
    println!("it names the schema      {}", made.schema() == course_said);

    // Validation lists each failure in words. An empty list means it validates.
    let none = |_: &str| None;
    println!(
        "grade 86                 {:?}",
        schema::validate(&course, &made, &none)?
    );
    let wrong = completion(icp.pre(), &course_said, 140)?;
    println!(
        "grade 140                {:?}",
        schema::validate(&course, &wrong, &none)?
    );

    // A changed credential does not parse: its digest no longer holds.
    let altered = made.text()?.replace("\"grade\":86", "\"grade\":99");
    match Credential::parse(&altered) {
        Ok(_) => println!("grade changed to 99      parsed"),
        Err(refused) => println!("grade changed to 99      refused: {refused}"),
    }

    // The issuer vouches for the credential: a seal of its digest in the log.
    let registries = Registries::new();
    let states = openkeri::registry::Registries::new();
    let schemas = |said: &str| (said == course_said).then(|| Value::Object(course.clone()));
    let report = |log: &Log| {
        credential_with(
            &made,
            &Held {
                log,
                registries: &registries,
                states: &states,
                credentials: &|_| None,
                schemas: Some(&schemas),
            },
        )
    };
    let before = report(&log);
    println!(
        "before the seal          ok {} {:?}",
        before.ok, before.problems
    );
    let ixn = interact(
        icp.pre(),
        1,
        icp.said(),
        vec![Seal::digest(made.said())?.to_json()],
    )?;
    log.process(signed(&ixn, &first))?;
    let after = report(&log);
    println!(
        "after the seal           ok {} {:?}",
        after.ok, after.problems
    );
    Ok(())
}
