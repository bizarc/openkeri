// Chapter 8: registries. A registry records whether a credential is issued or
// revoked. Each registry event counts only when the issuer's key event log
// anchors it with a seal.

use openkeri::acdc::{credential, credential_as, Terms};
use openkeri::event::{incept, interact, seal, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::merkle;
use openkeri::registry;
use openkeri::said::Kind;
use openkeri::tel::{self, Registries};
use serde_json::{json, Value};

const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const ISSUED: &str = "2027-03-15T00:00:00.000000+00:00";
const REVOKED: &str = "2027-09-01T00:00:00.000000+00:00";

/// The issuer: its key, its log, and the place of its latest event.
struct Issuer {
    key: Signer,
    pre: String,
    sn: u128,
    prior: String,
    log: Log,
}

impl Issuer {
    fn new() -> openkeri::Result<Self> {
        let key = Signer::from_seed(&[1; 32], true);
        let next = Signer::from_seed(&[2; 32], true);
        let icp = incept(&Inception::single(
            &key.public_key(),
            &key_digest(&next.public_key()),
        ))?;
        let mut log = Log::new();
        log.process(sign(&icp, &key))?;
        Ok(Self {
            key,
            pre: icp.pre().to_string(),
            sn: 0,
            prior: icp.said().to_string(),
            log,
        })
    }

    /// Anchors a seal in the log with an interaction event, and gives its sequence number.
    fn anchor(&mut self, seal: Value) -> openkeri::Result<u128> {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, vec![seal])?;
        self.log.process(sign(&ixn, &self.key))?;
        self.sn += 1;
        self.prior = ixn.said().to_string();
        Ok(self.sn)
    }
}

fn sign(event: &Event, signer: &Signer) -> Message {
    Message::new(event.clone(), vec![signer.sign_indexed(&event.raw, 0)])
}

fn main() -> openkeri::Result<()> {
    let mut issuer = Issuer::new()?;
    let mut registries = Registries::new();

    // ---- the registry of version 1 ----

    // A registry belongs to one issuer. Before the log anchors it, it does not count.
    let vcp = tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")?;
    match registries.process(vcp.clone(), &issuer.log) {
        Ok(()) => println!("registry, no anchor   accepted"),
        Err(refused) => println!("registry, no anchor   refused: {refused}"),
    }
    let at = issuer.anchor(seal(vcp.pre(), 0, vcp.said()))?;
    registries.process(vcp.clone(), &issuer.log)?;
    println!("registry, anchored    at event {at} of the issuer's log");

    // The credential names the registry.
    let made = credential(&Terms {
        issuer: issuer.pre.clone(),
        schema: SCHEMA.into(),
        registry: Some(vcp.pre().to_string()),
        dt: ISSUED.into(),
        data: json!({ "course": "Key management", "grade": 86 })
            .as_object()
            .expect("a map")
            .clone(),
        ..Terms::default()
    })?;
    println!(
        "made, not issued      {:?}",
        registries.status(vcp.pre(), made.said(), &issuer.log)
    );

    // Issue: a registry event, and a seal of it in the issuer's log.
    let iss = tel::issue(made.said(), vcp.pre(), ISSUED)?;
    issuer.anchor(seal(iss.pre(), 0, iss.said()))?;
    registries.process(iss.clone(), &issuer.log)?;
    println!(
        "issued                {:?}",
        registries.status(vcp.pre(), made.said(), &issuer.log)
    );

    // Revoke: the next event of the credential's log in the registry.
    let rev = tel::revoke(made.said(), vcp.pre(), iss.said(), REVOKED)?;
    issuer.anchor(seal(rev.pre(), 1, rev.said()))?;
    registries.process(rev, &issuer.log)?;
    println!(
        "revoked               {:?}",
        registries.status(vcp.pre(), made.said(), &issuer.log)
    );

    // ---- the registry of the ACDC specification ----

    let format = Format::v2(Kind::Json);
    let mut states = registry::Registries::new();
    let rip = registry::incept(&issuer.pre, "0ABrZXJpc3BlY3dvcmtyYXcw", ISSUED, format)?;
    issuer.anchor(rip.anchor()?)?;
    states.process(rip.clone(), &issuer.log)?;
    println!("specification, type   {}", rip.ilk());

    // A version 2 credential names the registry by the digest of its inception.
    let second = credential_as(
        &Terms {
            issuer: issuer.pre.clone(),
            schema: SCHEMA.into(),
            registry: Some(rip.said().to_string()),
            dt: ISSUED.into(),
            data: json!({ "course": "Witness operation", "grade": 91 })
                .as_object()
                .expect("a map")
                .clone(),
            ..Terms::default()
        },
        format,
    )?;
    println!(
        "before an update      {:?}",
        states.state(rip.said(), second.said(), &issuer.log)
    );

    // One kind of event states the credential's state, in the registry's own words.
    let upd = registry::update(
        rip.said(),
        1,
        rip.said(),
        ISSUED,
        second.said(),
        "issued",
        format,
    )?;
    issuer.anchor(upd.anchor()?)?;
    states.process(upd.clone(), &issuer.log)?;
    println!(
        "after the first       {:?}",
        states.state(rip.said(), second.said(), &issuer.log)
    );
    let again = registry::update(
        rip.said(),
        2,
        upd.said(),
        REVOKED,
        second.said(),
        "revoked",
        format,
    )?;
    issuer.anchor(again.anchor()?)?;
    states.process(again, &issuer.log)?;
    println!(
        "after the second      {:?}",
        states.state(rip.said(), second.said(), &issuer.log)
    );

    // Many registry events under one seal: the issuer anchors the root of a Merkle tree
    // whose leaves are the events' digests. Here they are the inception of a third registry
    // and its first update.
    let third = registry::incept(&issuer.pre, "0ABrZXJpc3BlY3dvcmtyYXcx", ISSUED, format)?;
    let first = registry::update(
        third.said(),
        1,
        third.said(),
        ISSUED,
        second.said(),
        "issued",
        format,
    )?;
    let leaves = vec![third.said().to_string(), first.said().to_string()];
    let root = merkle::root("E", &leaves)?;
    issuer.anchor(merkle::seal(&root)?.to_json())?;

    // The issuer's log has no seal of either event, so each needs the proof that its digest
    // is in the tree. The proofs travel beside the events, by sequence number in hex.
    let mut reader = registry::Registries::new();
    println!(
        "under a root, alone   {}",
        reader.process(third.clone(), &issuer.log).unwrap_err()
    );
    let proofs = json!({
        "0": merkle::proof("E", &leaves, 0)?.to_json(),
        "1": merkle::proof("E", &leaves, 1)?.to_json(),
    });
    println!(
        "proofs handed over    {}",
        reader.offer_proofs(third.said(), &proofs, &issuer.log)?
    );
    reader.process(third.clone(), &issuer.log)?;
    reader.process(first, &issuer.log)?;
    println!(
        "with its proof        {:?}",
        reader.state(third.said(), second.said(), &issuer.log)
    );
    // The reader keeps the proofs with the events, and gives them to the next reader.
    let held = reader
        .registry(third.said(), &issuer.log)
        .expect("the registry is held");
    println!("proofs to send on     {}", held.proofs() == proofs);
    Ok(())
}
