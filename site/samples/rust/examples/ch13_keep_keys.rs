// Chapter 13: keep keys. A keeper makes the keys of an identifier from one
// salt, signs with them, and moves them on at each rotation. A passcode gives
// the key pair that encrypts every secret the keeper stores.

use std::cell::Cell;
use std::rc::Rc;

use openkeri::event::{incept, rotate, Event, Inception, Message, Rotation};
use openkeri::keep::{self, Keeper, Terms};
use openkeri::kel::Log;
use openkeri::salt::Tier;
use openkeri::threshold::Threshold;

// A salt for this page only. A real one comes from `openkeri::keep::new_salt()`.
const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";
// A passcode for this page only.
const PASSCODE: &str = "0123456789abcdefghijk";

/// Bytes that count up in place of random bytes, so this page prints the same text each run.
/// A real keeper is made with `Keeper::new`, which asks the operating system.
fn counting() -> keep::Source {
    let next = Rc::new(Cell::new(1u8));
    Box::new(move |bytes: &mut [u8]| {
        let n = next.get();
        next.set(n.wrapping_add(1));
        bytes.fill(n);
        Ok(())
    })
}

/// A rotation of one key at a sequence number.
fn rotation(pre: &str, sn: u128, prior: &str, made: &keep::Keys) -> openkeri::Result<Event> {
    rotate(&Rotation {
        pre: pre.to_string(),
        sn,
        prior: prior.to_string(),
        keys: made.keys.clone(),
        threshold: Threshold::Simple(1),
        next: made.next.clone(),
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
}

/// Whether the keeper can still sign with a key.
fn holds(keeper: &Keeper, key: &str) -> bool {
    keeper.signer(key).is_ok()
}

fn main() -> openkeri::Result<()> {
    // The test tier stretches a salt fast. A real keeper uses `Tier::Low` or higher.
    let mut keeper = Keeper::with_source(Some(SALT), Tier::Test, counting())?;
    let mut log = Log::new();

    // ---- the keeper makes the keys, and signs ----

    let made = keeper.incept(&Terms::default())?;
    let icp = incept(&Inception::single(&made.keys[0], &made.next[0]))?;
    let pre = icp.pre().to_string();
    // The keeper files the keys under the identifier the inception gave.
    keeper.rename(&made.keys[0], &pre)?;
    let signatures = keeper.sign(&pre, &icp.raw)?;
    println!(
        "the inception, signed by the keeper  {:?}",
        log.process(Message::new(icp.clone(), signatures))?
    );
    let record = keeper
        .record(&pre)
        .expect("the keeper holds the identifier");
    println!(
        "the keeper holds                     {} retired, {} in use, {} next",
        record.old.keys.len(),
        record.new.keys.len(),
        record.next.keys.len()
    );

    // ---- rotations ----

    let first_key = made.keys[0].clone();
    let rotated = keeper.rotate(&pre, 1)?;
    let rot = rotation(&pre, 1, icp.said(), &rotated)?;
    let signatures = keeper.sign(&pre, &rot.raw)?;
    println!(
        "the first rotation                   {:?}",
        log.process(Message::new(rot.clone(), signatures))?
    );
    println!(
        "the first key, one rotation later    {}",
        if holds(&keeper, &first_key) {
            "held"
        } else {
            "erased"
        }
    );
    let again = keeper.rotate(&pre, 1)?;
    let rot2 = rotation(&pre, 2, rot.said(), &again)?;
    let signatures = keeper.sign(&pre, &rot2.raw)?;
    println!(
        "the second rotation                  {:?}",
        log.process(Message::new(rot2, signatures))?
    );
    println!(
        "the first key, two rotations later   {}",
        if holds(&keeper, &first_key) {
            "held"
        } else {
            "erased"
        }
    );
    // The salt makes the first key again.
    let remade = keeper.reproduce(&pre, 0, 0, 1)?;
    println!(
        "the first key, made from the salt    {}",
        remade[0].signer.public_key() == first_key
    );

    // ---- a passcode protects what the keeper stores ----

    let stored = keeper.export();
    println!(
        "stored in the clear, the salt shows  {}",
        stored.to_string().contains(SALT)
    );
    let (seed, aeid) = keep::passcode(PASSCODE, Tier::Test)?;
    keeper.protect(&seed)?;
    println!(
        "the keeper encrypts to the key       {}",
        keeper.aeid() == aeid
    );
    let stored = keeper.export();
    let text = stored.to_string();
    println!(
        "stored under protection, the salt shows  {}",
        text.contains(SALT)
    );
    println!(
        "the passcode's seed is stored            {}",
        text.contains(seed.as_str())
    );
    println!(
        "the stored salt begins                   {}",
        &stored["salt"].as_str().unwrap_or("")[..4]
    );

    // The stored form opens with the passcode, and with nothing else.
    match Keeper::import_with(&stored, None, counting()) {
        Ok(_) => println!("opened with no passcode       yes"),
        Err(refused) => println!("opened with no passcode       refused: {refused}"),
    }
    let (wrong, _) = keep::passcode("1123456789abcdefghijk", Tier::Test)?;
    match Keeper::import_with(&stored, Some(&wrong), counting()) {
        Ok(_) => println!("opened with another passcode  yes"),
        Err(refused) => println!("opened with another passcode  refused: {refused}"),
    }
    let (seed_again, _) = keep::passcode(PASSCODE, Tier::Test)?;
    let opened = Keeper::import_with(&stored, Some(&seed_again), counting())?;
    println!(
        "opened with the passcode, it signs as before  {}",
        opened.sign(&pre, b"a message")? == keeper.sign(&pre, b"a message")?
    );
    match keep::passcode("too short", Tier::Test) {
        Ok(_) => println!("a short passcode              taken"),
        Err(refused) => println!("a short passcode              refused: {refused}"),
    }
    Ok(())
}
