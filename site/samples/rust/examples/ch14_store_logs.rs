// Chapter 14: store logs. A log behind a store writes each change as it
// happens. The store opens again as the same log, and a store that was altered
// does not open. The same code then runs on a file.

use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::store::{Change, Memory, Store, Stored};
use openkeri_store::File;

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: &Event, by: &Signer) -> Message {
    Message::new(event.clone(), vec![by.sign_indexed(&event.raw, 0)])
}

/// The number of records in each table the log uses.
fn records(store: &dyn Store) -> openkeri::Result<String> {
    Ok(format!(
        "{} events, {} waiting",
        store.range("kel.event", b"")?.len(),
        store.range("kel.escrow", b"")?.len()
    ))
}

/// The events a log holds of one identifier, in the order it took them in.
fn events(log: &Log, pre: &str) -> openkeri::Result<Vec<Message>> {
    match log.read(pre)? {
        Some(kel) => kel.replay_messages(0).collect(),
        None => Ok(Vec::new()),
    }
}

fn main() -> openkeri::Result<()> {
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))?;
    let pre = icp.pre().to_string();
    let first = interact(&pre, 1, icp.said(), vec![])?;
    let second = interact(&pre, 2, first.said(), vec![])?;

    // ---- a log behind a store in memory ----

    let mut log = Stored::new(Log::new(), Memory::new())?;
    println!("an empty log                     {}", records(log.store())?);

    // Every change goes through `update`, which writes what the change made.
    let taken = log.update(|l| l.process(signed(&icp, &signer(1))))??;
    println!(
        "the inception: {taken:?}          {}",
        records(log.store())?
    );
    let taken = log.update(|l| l.process(signed(&icp, &signer(1))))??;
    println!("the same event: {taken:?}        {}", records(log.store())?);
    // An event signed by a key that is not the identifier's is refused, and nothing is written.
    let refused = log.update(|l| l.process(signed(&first, &signer(9))))?;
    println!(
        "an event with a wrong signature  {}, {}",
        if refused.is_err() { "refused" } else { "taken" },
        records(log.store())?
    );
    // Event 2 arrives before event 1. It waits, and the store holds it while it waits.
    let taken = log.update(|l| l.receive(signed(&second, &signer(1)), Source::Remote))??;
    println!("event 2 first: {taken:?}");
    println!("                                 {}", records(log.store())?);
    let taken = log.update(|l| l.receive(signed(&first, &signer(1)), Source::Remote))??;
    println!(
        "then event 1: {taken:?}           {}",
        records(log.store())?
    );
    // The state is read through the wrapper, as from any log.
    println!(
        "the log is at sequence number    {}",
        log.kel(&pre)
            .and_then(|k| k.state().cloned())
            .map_or(0, |s| s.sn)
    );

    // ---- the store opens again as the same log ----

    let (was, store) = log.into_parts();
    let again = Log::open(&store)?;
    println!(
        "opened again, the same events    {}",
        events(&again, &pre)? == events(&was, &pre)?
    );
    println!(
        "opened again, the same key state {}",
        again.kel(&pre).and_then(|k| k.state().cloned())
            == was.kel(&pre).and_then(|k| k.state().cloned())
    );

    // ---- a store that was altered does not open ----

    let held = store.range("kel.event", b"")?;
    // One character of a stored signature is changed.
    let mut forged = store.clone();
    let (key, mut value) = held[1].clone();
    let place = value.len() - 3;
    value[place] = if value[place] == b'A' { b'B' } else { b'A' };
    forged.apply(&[Change::put("kel.event", key, value)])?;
    match Log::open(&forged) {
        Ok(_) => println!("a changed signature   opened"),
        Err(refused) => println!("a changed signature   refused: {refused}"),
    }
    // An event is removed from the middle.
    let mut cut = store.clone();
    cut.apply(&[Change::delete("kel.event", held[1].0.clone())])?;
    match Log::open(&cut) {
        Ok(_) => println!("an event removed      opened"),
        Err(refused) => println!("an event removed      refused: {refused}"),
    }

    // ---- the same log in a file ----

    let path = std::env::temp_dir().join(format!("openkeri-ch14-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
    {
        let mut log = Stored::new(Log::new(), File::open(&path)?)?;
        log.update(|l| l.process(signed(&icp, &signer(1))))??;
        log.update(|l| l.process(signed(&first, &signer(1))))??;
        println!("the file holds the tables   {:?}", log.store().tables()?);
        // The log and its file are closed here.
    }
    let mut log = Stored::open(File::open(&path)?, |s| Log::open(s))?;
    println!(
        "the file, opened again, is at sequence number  {}",
        log.kel(&pre)
            .and_then(|k| k.state().cloned())
            .map_or(0, |s| s.sn)
    );
    let taken = log.update(|l| l.process(signed(&second, &signer(1))))??;
    println!("the next event: {taken:?}    {}", records(log.store())?);
    drop(log);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
    Ok(())
}
