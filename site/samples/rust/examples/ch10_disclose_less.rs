// Chapter 10: disclose less. One credential is shown in its compact form, with
// one section in full, and with one attribute out of three. Then one
// credential is issued as a set of copies that cannot be linked by digest.

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::bulk;
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::Registries;
use openkeri::said::{Kind, Sad};
use openkeri::salt::{self, Tier};
use serde_json::{json, Value};

const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const DT: &str = "2027-03-15T00:00:00.000000+00:00";
/// The salt the issuer and the holder share. Sixteen fixed bytes, so the page shows the same
/// output each time.
const SALT: &[u8] = b"0123456789abcdef";

fn signed(event: &Event, signer: &Signer) -> Message {
    Message::new(event.clone(), vec![signer.sign_indexed(&event.raw, 0)])
}

fn map(value: Value) -> Sad {
    value.as_object().expect("a map").clone()
}

/// One word for what a field holds: a digest in the place of a block, or the block.
fn form(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "digest",
        _ => "in full",
    }
}

fn main() -> openkeri::Result<()> {
    let key = Signer::from_seed(&[1; 32], true);
    let icp = incept(&Inception::single(
        &key.public_key(),
        &key_digest(&Signer::from_seed(&[2; 32], true).public_key()),
    ))?;
    let mut log = Log::new();
    log.process(signed(&icp, &key))?;
    let format = Format::v2(Kind::Json);
    let nonce = |path: &str| salt::nonce(SALT, path, Tier::Test);

    // ---- compact and partial disclosure ----

    // A private credential: a nonce at the top and in the attribute section.
    let full = credential_as(
        &Terms {
            issuer: icp.pre().to_string(),
            schema: SCHEMA.into(),
            nonce: Some(nonce("top")?),
            attribute_nonce: Some(nonce("attributes")?),
            dt: DT.into(),
            data: map(json!({ "name": "Ada Brown", "course": "Key management", "grade": 86 })),
            rules: Some(json!({ "d": "", "use": { "l": "Not to be passed on." } })),
            ..Terms::default()
        },
        format,
    )?;
    let compact = full.compact()?;
    println!(
        "full      a: {}, r: {}",
        form(&full.sad["a"]),
        form(&full.sad["r"])
    );
    println!(
        "compact   a: {}, r: {}",
        form(&compact.sad["a"]),
        form(&compact.sad["r"])
    );
    println!("one digest for both    {}", full.said() == compact.said());
    println!(
        "sizes in characters    {} and {}",
        full.raw.len(),
        compact.raw.len()
    );

    // The holder shows the rules first, and the attributes only after they are agreed.
    let rules_only = full.disclose(&["r"])?;
    println!(
        "rules only   a: {}, r: {}",
        form(&rules_only.sad["a"]),
        form(&rules_only.sad["r"])
    );
    println!(
        "the same digest        {}",
        rules_only.said() == full.said()
    );
    let then = compact.expand(&[full.sad["a"].clone(), full.sad["r"].clone()])?;
    println!("expanded later, equal  {}", then.sad == full.sad);

    // A block that is not the credential's is refused.
    let other = json!({ "d": full.sad["a"]["d"], "u": nonce("attributes")?, "grade": 99 });
    match compact.expand(&[other]) {
        Ok(_) => println!("a changed block        taken"),
        Err(refused) => println!("a changed block        refused: {refused}"),
    }

    // ---- selective disclosure ----

    // Three blocks in an aggregate section, each with a nonce of its own.
    let selective = credential_as(
        &Terms {
            issuer: icp.pre().to_string(),
            schema: SCHEMA.into(),
            nonce: Some(nonce("top")?),
            aggregate: Some(vec![
                json!({ "d": "", "u": nonce("0")?, "name": "Ada Brown" }),
                json!({ "d": "", "u": nonce("1")?, "course": "Key management" }),
                json!({ "d": "", "u": nonce("2")?, "grade": 86 }),
            ]),
            ..Terms::default()
        },
        format,
    )?;
    let grade_only = selective.disclose(&["A", "A.3"])?;
    let shown: Vec<&str> = grade_only
        .aggregate()
        .expect("the list is held")
        .iter()
        .map(form)
        .collect();
    println!("three blocks, one shown  {shown:?}");
    println!(
        "the block shown          {}",
        grade_only.aggregate().expect("held")[2]["grade"]
    );
    println!(
        "the same digest          {}",
        grade_only.said() == selective.said()
    );
    println!(
        "the same aggregate       {}",
        grade_only.aggregate_id() == selective.aggregate_id()
    );

    // ---- bulk issuance ----

    // One template, one salt, three copies. Every nonce in every copy comes from the salt.
    let template = Terms {
        issuer: icp.pre().to_string(),
        schema: SCHEMA.into(),
        dt: DT.into(),
        data: map(json!({ "name": "Ada Brown", "grade": 86 })),
        ..Terms::default()
    };
    let set = bulk::issue(&template, 3, SALT, Tier::Test, format)?;
    let mut digests: Vec<&str> = set.credentials.iter().map(Credential::said).collect();
    digests.dedup();
    println!("copies with their own digest  {}", digests.len());

    // The issuer anchors one value for the whole set.
    let states = Registries::new();
    let proof = set.proof(1)?;
    match bulk::verify(&set.credentials[1], &proof, None, &log, &states) {
        Ok(anchor) => println!("copy 1, before the seal       {anchor:?}"),
        Err(refused) => println!("copy 1, before the seal       refused: {refused}"),
    }
    let ixn = interact(icp.pre(), 1, icp.said(), vec![set.seal()?.to_json()])?;
    log.process(signed(&ixn, &key))?;
    println!(
        "copy 1, after the seal        {:?}",
        bulk::verify(&set.credentials[1], &proof, None, &log, &states)?
    );

    // The proof holds a list of blinded digests. None of them is a copy's digest.
    println!(
        "a copy's digest in the list   {}",
        proof.blinded.iter().any(|b| digests.contains(&b.as_str()))
    );
    // The proof of copy 1 does not pass for copy 2.
    match bulk::verify(&set.credentials[2], &proof, None, &log, &states) {
        Ok(anchor) => println!("copy 2 with copy 1's proof    {anchor:?}"),
        Err(refused) => println!("copy 2 with copy 1's proof    refused: {refused}"),
    }
    Ok(())
}
