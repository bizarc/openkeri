// Chapter 6: a delegated identifier, and a multi-signature group. A delegated
// event counts only when the delegator's log anchors it with a seal. A group
// event counts only when its members' signatures meet the threshold.

use openkeri::delegation::{self, Policy};
use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::group::Gathering;
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::threshold::Threshold;
use serde_json::json;

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: &Event, signer: &Signer) -> Message {
    Message::new(event.clone(), vec![signer.sign_indexed(&event.raw, 0)])
}

fn main() -> openkeri::Result<()> {
    // ---- delegation ----

    // The delegator: an identifier with one key, in its controller's own log.
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))?;
    let mut delegator = Log::new();
    delegator.own(icp.pre());
    delegator.process_local(signed(&icp, &signer(1)))?;

    // The delegate names its delegator in its inception. Its identifier is the event's digest.
    let dip = incept(&Inception {
        delegator: Some(icp.pre().to_string()),
        ..Inception::single(
            &signer(41).public_key(),
            &key_digest(&signer(42).public_key()),
        )
    })?;
    println!("the delegate's first event      {}", dip.ilk());
    println!(
        "its identifier is its digest    {}",
        dip.pre() == dip.said()
    );

    // A validator holds the delegator's log. The delegated event waits there.
    let mut validator = Log::new();
    validator.process(signed(&icp, &signer(1)))?;
    println!(
        "validator, before approval      {:?}",
        validator.receive(signed(&dip, &signer(41)), Source::Remote)?
    );

    // The delegator checks the event and gets the seal to anchor.
    let seal = delegation::approve(
        &delegator,
        &signed(&dip, &signer(41)),
        Source::Local,
        Policy::default(),
    )?;
    println!("the seal                        {seal}");
    let ixn = interact(icp.pre(), 1, icp.said(), vec![seal])?;
    delegator.process_local(signed(&ixn, &signer(1)))?;

    // The validator sees the anchoring event, and the delegated event leaves escrow.
    println!(
        "validator, the anchoring event  {:?}",
        validator.receive(signed(&ixn, &signer(1)), Source::Remote)?
    );
    let state = validator
        .kel(dip.pre())
        .and_then(|kel| kel.state().cloned())
        .expect("the delegated event was accepted");
    println!(
        "the delegate's delegator        {}",
        state.delegator.as_deref() == Some(icp.pre())
    );

    // ---- a group ----

    // Three members, each with a key. Any two of them meet the threshold.
    let members = [signer(11), signer(21), signer(31)];
    let weights = Threshold::from_json(&json!(["1/2", "1/2", "1/2"]))?;
    let group = incept(&Inception {
        keys: members.iter().map(Signer::public_key).collect(),
        threshold: weights.clone(),
        next: [12, 22, 32]
            .iter()
            .map(|n| key_digest(&signer(*n).public_key()))
            .collect(),
        next_threshold: weights,
        ..Inception::single(
            &members[0].public_key(),
            &key_digest(&signer(12).public_key()),
        )
    })?;

    let mut log = Log::new();
    let mut gathering = Gathering::new(group.clone(), &log)?;
    let from_third = gathering.sign(&members[2])?;
    println!("the third member signs at place {}", from_third.index);
    println!("one signature is enough         {}", gathering.ready());
    println!(
        "a log, one signature            {:?}",
        log.receive(gathering.complete(), Source::Remote)?
    );

    // The first member signs on its own device and sends its signature.
    let from_first = Gathering::new(group.clone(), &log)?.sign(&members[0])?;
    println!(
        "the first member's is new       {}",
        gathering.add(from_first)?
    );
    println!("two signatures are enough       {}", gathering.ready());
    println!(
        "a log, two signatures           {:?}",
        log.receive(gathering.complete(), Source::Remote)?
    );

    // A signature by a key that is not the group's is refused.
    match gathering.sign(&signer(99)) {
        Ok(_) => println!("an outsider                     signed"),
        Err(refused) => println!("an outsider                     refused: {refused}"),
    }
    Ok(())
}
