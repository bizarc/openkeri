// Chapter 2: create an identifier. Two key pairs are stretched from one salt:
// the pair that signs now, and the pair the first rotation will reveal. The
// inception event states the first key and the digest of the second. The
// identifier is the digest of that event.

use openkeri::event::{incept, Inception, Message};
use openkeri::keep::Sequence;
use openkeri::kel::{Log, Outcome};
use openkeri::keys::key_digest;
use openkeri::salt::Tier;

// A salt for this page only. A real one comes from `openkeri::keep::new_salt()`.
const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";

fn main() -> openkeri::Result<()> {
    // The keys of one identifier, by rotation number and key number.
    let sequence = Sequence::new(SALT, "site-chapter-2", Tier::Low)?;
    let now = sequence.key(0, 0, true)?;
    let next = sequence.key(1, 1, true)?;
    println!("key      {}", now.signer.public_key());
    println!("next     {}", key_digest(&next.signer.public_key()));

    // Inception: one signing key, and a commitment to the next one by digest.
    let icp = incept(&Inception::single(
        &now.signer.public_key(),
        &key_digest(&next.signer.public_key()),
    ))?;
    println!("pre      {}", icp.pre());
    println!("event    {}", icp.text());

    // The controller signs the event's bytes. A log accepts it by its own rules.
    let signature = now.signer.sign_indexed(&icp.raw, 0);
    let mut log = Log::new();
    let outcome = log.process(Message::new(icp.clone(), vec![signature]))?;
    assert_eq!(outcome, Outcome::Accepted);

    let state = log
        .kel(icp.pre())
        .and_then(|kel| kel.state().cloned())
        .expect("the log holds the identifier");
    println!("sn       {}", state.sn);
    println!("keys     {:?}", state.keys);
    println!("commits  {:?}", state.next);

    // The same salt and path give the same key again: nothing else is stored.
    let again = Sequence::new(SALT, "site-chapter-2", Tier::Low)?.key(0, 0, true)?;
    println!(
        "again    {}",
        again.signer.public_key() == now.signer.public_key()
    );
    Ok(())
}
