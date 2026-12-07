// Chapter 3: sign and verify against the key state. A verifier does not ask
// "is this signature by this key?" but "is this signature by the keys that
// this identifier's log put in force?".

use openkeri::event::{incept, interact, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::verify::signed_at;

fn main() -> openkeri::Result<()> {
    // The controller: an identifier with one key, as in chapter 2.
    let now = Signer::from_seed(&[1; 32], true);
    let next = Signer::from_seed(&[2; 32], true);
    let icp = incept(&Inception::single(
        &now.public_key(),
        &key_digest(&next.public_key()),
    ))?;
    let inception = Message::new(icp.clone(), vec![now.sign_indexed(&icp.raw, 0)]);

    // The controller signs a statement with its current key.
    let statement = b"The meeting is on 15 March.";
    let signature = now.sign_indexed(statement, 0);

    // The verifier holds the log as text and no keys of its own.
    let mut log = Log::new();
    log.process_stream(&inception.encode()?)?;
    let kel = log.kel(icp.pre()).expect("the log holds the identifier");

    println!(
        "by the keys in force       {}",
        signed_at(kel, 0, statement, std::slice::from_ref(&signature))
    );
    println!(
        "a changed statement        {}",
        signed_at(kel, 0, b"The meeting is on 16 March.", &[signature])
    );
    let stranger = Signer::from_seed(&[9; 32], true);
    println!(
        "another key                {}",
        signed_at(kel, 0, statement, &[stranger.sign_indexed(statement, 0)])
    );

    // The log itself is signed the same way. An interaction event signed by a key
    // that is not in force is refused, with the reason.
    let ixn = interact(icp.pre(), 1, icp.said(), vec![])?;
    let forged = Message::new(ixn.clone(), vec![stranger.sign_indexed(&ixn.raw, 0)]);
    match log.process(forged) {
        Ok(outcome) => println!("forged event               {outcome:?}"),
        Err(refused) => println!("forged event               refused: {refused}"),
    }
    let honest = Message::new(ixn.clone(), vec![now.sign_indexed(&ixn.raw, 0)]);
    println!("honest event               {:?}", log.process(honest)?);
    Ok(())
}
