// Chapter 4: rotate keys. The inception committed to the next key by digest.
// A rotation must reveal that key and be signed by it, so holding the current
// signing key is not enough to rotate.

use openkeri::event::{incept, rotate, Event, Inception, Message, Rotation};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::threshold::Threshold;
use openkeri::verify::signed_at;

/// A rotation of `pre` at sequence number 1 that reveals `reveal` and commits to `commit`.
fn rotation(icp: &Event, reveal: &Signer, commit: &Signer) -> openkeri::Result<Event> {
    rotate(&Rotation {
        pre: icp.pre().to_string(),
        sn: 1,
        prior: icp.said().to_string(),
        keys: vec![reveal.public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&commit.public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
}

fn signed(event: Event, signer: &Signer) -> Message {
    let signature = signer.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn main() -> openkeri::Result<()> {
    let first = Signer::from_seed(&[1; 32], true);
    let second = Signer::from_seed(&[2; 32], true);
    let third = Signer::from_seed(&[3; 32], true);

    let icp = incept(&Inception::single(
        &first.public_key(),
        &key_digest(&second.public_key()),
    ))?;
    let mut log = Log::new();
    log.process(signed(icp.clone(), &first))?;

    // A thief holds the current signing key and tries to rotate to a key of its own.
    let thief = Signer::from_seed(&[9; 32], true);
    let to_thief = rotation(&icp, &thief, &thief)?;
    match log.process(signed(to_thief, &thief)) {
        Ok(outcome) => println!("thief, own key       {outcome:?}"),
        Err(refused) => println!("thief, own key       refused: {refused}"),
    }

    // The thief tries again, keeping the stolen current key in place.
    let keep_stolen = rotation(&icp, &first, &thief)?;
    match log.process(signed(keep_stolen, &first)) {
        Ok(outcome) => println!("thief, stolen key    {outcome:?}"),
        Err(refused) => println!("thief, stolen key    refused: {refused}"),
    }

    // The controller reveals the key it committed to, and commits to a third.
    let rot = rotation(&icp, &second, &third)?;
    println!(
        "controller           {:?}",
        log.process(signed(rot, &second))?
    );

    let kel = log.kel(icp.pre()).expect("the log holds the identifier");
    let state = kel.state().expect("a held log has an event");
    println!("sn                   {}", state.sn);
    println!(
        "key is the second    {}",
        state.keys == [second.public_key()]
    );
    println!(
        "commits to the third {}",
        state.next == [key_digest(&third.public_key())]
    );

    // A signature is judged by the keys in force at a point in the log.
    let statement = b"signed before the rotation";
    let old = [first.sign_indexed(statement, 0)];
    println!(
        "old key, at event 0  {}",
        signed_at(&kel, 0, statement, &old)?
    );
    println!(
        "old key, at event 1  {}",
        signed_at(&kel, 1, statement, &old)?
    );
    Ok(())
}
