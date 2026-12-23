// Chapter 12: watchers and duplicity. A controller signs two versions of one
// event and shows each to a different watcher. A validator that compares its
// watchers finds the conflict. A juror keeps the two versions as evidence, and
// a judge checks the evidence for itself.

use openkeri::event::{incept, interact, rotate, Event, Inception, Message, Rotation};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::threshold::Threshold;
use openkeri::watch::{self, Juror, Watcher};
use serde_json::json;

/// A witness's key: one that cannot rotate.
fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: &Event, signer: &Signer) -> Message {
    Message::new(event.clone(), vec![signer.sign_indexed(&event.raw, 0)])
}

fn main() -> openkeri::Result<()> {
    let first = Signer::from_seed(&[1; 32], true);
    let second = Signer::from_seed(&[2; 32], true);

    // Three witnesses, and a tally of one: one receipt is enough for each event.
    let icp = incept(&Inception {
        witnesses: (0..3).map(|n| witness_key(n).public_key()).collect(),
        witness_threshold: 1,
        ..Inception::single(&first.public_key(), &key_digest(&second.public_key()))
    })?;
    let pre = icp.pre().to_string();
    let mut inception = signed(&icp, &first);
    inception.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];

    // Two versions of event 1. The controller signs both. Witness 0 signs one of them, and
    // witness 1 signs the other.
    let version = |data: Vec<serde_json::Value>, by: u8| -> openkeri::Result<Message> {
        let ixn = interact(&pre, 1, icp.said(), data)?;
        let mut message = signed(&ixn, &first);
        message.witness_signatures = vec![witness_key(by).sign_indexed(&ixn.raw, u32::from(by))];
        Ok(message)
    };
    let a = version(vec![], 0)?;
    let b = version(vec![json!({ "d": icp.said() })], 1)?;
    println!(
        "two events at sequence number 1, with one digest  {}",
        a.event.said() == b.event.said()
    );

    // Three watchers. Each keeps the first version it sees of every event.
    let mut watchers = [Watcher::new(), Watcher::new(), Watcher::new()];
    println!(
        "before any watcher has the log    {:?}",
        watch::poll(&[&watchers[0]], &pre, 2)?
    );
    for watcher in &mut watchers {
        watcher.see(inception.clone())?;
    }
    let poll = |w: &[Watcher; 3]| watch::poll(&[&w[0], &w[1], &w[2]], &pre, 2);
    let short = |agreement: watch::Agreement| match agreement {
        watch::Agreement::Agreed { sn, said } => {
            format!("Agreed {{ sn: {sn}, said: {}… }}", &said[..4])
        }
        other => format!("{other:?}"),
    };
    println!(
        "three watchers, the inception     {}",
        short(poll(&watchers)?)
    );
    println!(
        "one watcher, where two are asked  {:?}",
        watch::poll(&[&watchers[0]], &pre, 2)?
    );

    // Watcher 0 is shown version A. It is ahead of the others, and no watcher contradicts it.
    println!(
        "watcher 0 sees version A          {:?}",
        watchers[0].see(a.clone())?
    );
    println!(
        "three watchers                    {}",
        short(poll(&watchers)?)
    );

    // Watcher 1 is shown version B. Each watcher holds a log with no fault in it.
    println!(
        "watcher 1 sees version B          {:?}",
        watchers[1].see(b.clone())?
    );
    println!(
        "three watchers                    {}",
        short(poll(&watchers)?)
    );
    println!(
        "watcher 0 alone finds duplicity   {}",
        watchers[0]
            .log
            .kel(&pre)
            .is_some_and(|k| k.is_duplicitous())
    );

    // A juror reads a watcher's log. When the watcher is shown the other version, the juror
    // keeps both versions, with their signatures and receipts.
    let mut juror = Juror::new();
    println!(
        "the juror finds, before           {}",
        juror.examine(&watchers[0].log)?
    );
    println!(
        "watcher 0 sees version B          {:?}",
        watchers[0].see(b.clone())?
    );
    println!(
        "the juror finds, after            {}",
        juror.examine(&watchers[0].log)?
    );
    println!(
        "watcher 0's own juror holds       {}",
        watchers[0].juror.evidence(&pre)?.len()
    );
    let evidence = juror.evidence(&pre)?[0].clone();
    println!(
        "the evidence                      sequence number {}, held {}…, other {}…",
        evidence.sn,
        &evidence.held.event.said()[..4],
        &evidence.other.event.said()[..4]
    );

    // A judge holds the inception and nothing more. It processes the two versions in a copy
    // of its own log.
    let judge = &watchers[2].log;
    println!(
        "the judge's verdict               {:?}",
        watch::judge(judge, &evidence)
    );
    println!(
        "the judge's own log holds event 1 {}",
        match judge.kel(&pre) {
            Some(kel) => kel.event_at(1)?.is_some(),
            None => false,
        }
    );
    // Evidence whose second version has no signature proves nothing.
    let mut unsigned = evidence.clone();
    unsigned.other.signatures.clear();
    println!(
        "evidence with no signature        {:?}",
        watch::judge(judge, &unsigned)
    );
    // Two copies of one version are not two versions.
    let mut same = evidence.clone();
    same.other = same.held.clone();
    println!(
        "evidence with one version twice   {:?}",
        watch::judge(judge, &same)
    );

    // A rotation that replaces an interaction event is recovery. A juror finds nothing in it.
    let third = Signer::from_seed(&[3; 32], true);
    let mut log = Log::new();
    let plain = incept(&Inception::single(
        &first.public_key(),
        &key_digest(&second.public_key()),
    ))?;
    log.process(signed(&plain, &first))?;
    let ixn = interact(plain.pre(), 1, plain.said(), vec![])?;
    log.process(signed(&ixn, &first))?;
    let rot = rotate(&Rotation {
        pre: plain.pre().to_string(),
        sn: 1,
        prior: plain.said().to_string(),
        keys: vec![second.public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&third.public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })?;
    println!(
        "a rotation at sequence number 1   {:?}",
        log.process(signed(&rot, &second))?
    );
    println!(
        "a juror finds in that log         {}",
        Juror::new().examine(&log)?
    );
    Ok(())
}
