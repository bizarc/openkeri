// Chapter 5: witnesses and receipts. An identifier names three witnesses and
// asks for two receipts. A validator holds an event until two receipts are
// there. A rotation then replaces one witness. Last, an identifier whose
// backer is a ledger registrar: a validator counts the registrar once its
// ledger holds the event for good.

use openkeri::event::{incept, rotate, Event, Inception, Message, Rotation};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::ledger::{self, Memory};
use openkeri::registrar::{self, Registrar};
use openkeri::seal::Seal;
use openkeri::threshold::Threshold;
use openkeri::witness::{self, Answer, Promulgation, Witness, Witnessed};
use serde_json::json;

/// A witness's key: one that cannot rotate.
fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: &Event, signer: &Signer) -> Message {
    Message::new(event.clone(), vec![signer.sign_indexed(&event.raw, 0)])
}

fn receipt(witnessed: Witnessed) -> Message {
    match witnessed {
        Witnessed::Receipt(receipt) => *receipt,
        other => panic!("no receipt: {other:?}"),
    }
}

/// The controller visits its witnesses in turn until each holds every receipt.
fn promulgate(
    controller: &mut Log,
    pool: &mut [Witness],
    message: Message,
) -> openkeri::Result<(Promulgation, usize)> {
    let mut round = Promulgation::start(controller, message, Source::Local)?;
    let mut visits = 0;
    while let Some(visit) = round.next() {
        visits += 1;
        let witness = pool
            .iter_mut()
            .find(|w| w.pre() == visit.witness)
            .expect("the pool holds each witness the event names");
        let answer = if visit.message.event.ilk() == "rct" {
            witness.receipt(visit.message)?;
            Answer::Taken
        } else {
            Answer::Receipt(Box::new(receipt(
                witness.witness(visit.message, Source::Local)?,
            )))
        };
        round.visited(controller, answer)?;
    }
    Ok((round, visits))
}

fn main() -> openkeri::Result<()> {
    let first = Signer::from_seed(&[1; 32], true);
    let second = Signer::from_seed(&[2; 32], true);
    let third = Signer::from_seed(&[3; 32], true);
    let mut pool: Vec<Witness> = (0..4)
        .map(|n| Witness::new(witness_key(n)))
        .collect::<openkeri::Result<_>>()?;

    // Three witnesses, and a tally of two.
    let icp = incept(&Inception {
        witnesses: pool[..3].iter().map(|w| w.pre().to_string()).collect(),
        witness_threshold: 2,
        ..Inception::single(&first.public_key(), &key_digest(&second.public_key()))
    })?;
    let pre = icp.pre().to_string();

    // Each witness checks the controller's signature, then signs the event.
    let from_0 = receipt(pool[0].witness(signed(&icp, &first), Source::Local)?);
    let from_1 = receipt(pool[1].witness(signed(&icp, &first), Source::Local)?);
    println!(
        "a receipt is a message of type       {}",
        from_0.event.ilk()
    );

    // A validator is shown the event with one receipt, then the second.
    let mut validator = Log::new();
    let mut shown = signed(&icp, &first);
    shown.witness_signatures = from_0.witness_signatures.clone();
    println!(
        "validator, one receipt               {:?}",
        validator.receive(shown, Source::Remote)?
    );
    println!(
        "validator, the second receipt        {:?}",
        validator.receive(from_1, Source::Remote)?
    );
    println!(
        "tally                                {:?}",
        witness::tally(&validator, &pre, 0)?.expect("the log holds the event")
    );

    // The controller's own round: every witness ends with every receipt.
    let mut controller = Log::new();
    controller.own(&pre);
    let (round, visits) = promulgate(&mut controller, &mut pool[..3], signed(&icp, &first))?;
    println!("visits for 3 witnesses               {visits}");
    println!(
        "receipts on the event                {}",
        round.message().witness_signatures.len()
    );

    // A rotation cuts the third witness and adds a fourth.
    let rot = rotate(&Rotation {
        pre: pre.clone(),
        sn: 1,
        prior: icp.said().to_string(),
        keys: vec![second.public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&third.public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 2,
        cuts: vec![pool[2].pre().to_string()],
        adds: vec![pool[3].pre().to_string()],
        data: vec![],
        delegated: false,
        config: vec![],
    })?;
    // The new witness needs the log so far before it can check the rotation.
    pool[3].log.process(round.message().clone())?;
    let (round, visits) = promulgate(&mut controller, &mut pool, signed(&rot, &second))?;
    println!("visits after the change              {visits}");
    println!(
        "validator, the rotation              {:?}",
        validator.receive(round.message().clone(), Source::Remote)?
    );
    let state = validator
        .kel(&pre)
        .and_then(|kel| kel.state().cloned())
        .expect("the log holds the identifier");
    println!(
        "the fourth witness is in force       {}",
        state.witnesses.iter().any(|w| w == pool[3].pre())
    );
    println!(
        "the third witness is in force        {}",
        state.witnesses.iter().any(|w| w == pool[2].pre())
    );

    // The tallies that keep agreement safe with 4 witnesses of which 1 is faulty.
    println!(
        "tallies for 4 witnesses, 1 faulty    {:?}",
        witness::immune(4, 1)
    );

    // A backer may be a ledger registrar in place of a witness. It supports an event by
    // anchoring it on its ledger. The identifier says so with the trait `RB`, and seals the
    // digest of a block that describes the registrar.
    let registrar_key = witness_key(9).public_key();
    let block = registrar::describe(vec![("ledger", json!("memory"))])?;
    let digest = block["d"].as_str().expect("the block has its digest");
    let fourth = Signer::from_seed(&[4; 32], true);
    let fifth = Signer::from_seed(&[5; 32], true);
    let backed = incept(&Inception {
        data: vec![Seal::backer(&registrar_key, digest)?.to_json()],
        witnesses: vec![registrar_key.clone()],
        witness_threshold: 1,
        config: vec!["RB".into()],
        ..Inception::single(&fourth.public_key(), &key_digest(&fifth.public_key()))
    })?;

    // A validator holds the event back, and says which ledger entry it waits on.
    let mut reader = Log::new();
    println!(
        "validator, a ledger for a backer     {:?}",
        reader.receive(signed(&backed, &fourth), Source::Remote)?
    );
    println!(
        "ledger entries it waits on           {}",
        reader.wanted()?.len()
    );

    // The registrar owes its ledger the entry. This ledger confirms what it takes later, so
    // the entry is pending at first, and a pending entry counts for nothing.
    let mut registrar = Registrar::new(&registrar_key)?;
    registrar.register(signed(&backed, &fourth), Source::Local)?;
    let mut book = Memory::held();
    println!(
        "written, held for good               {}",
        registrar.settle(&mut book)?
    );
    println!(
        "validator reads a pending entry      {}",
        reader.read_ledger(&registrar_key, &book)?
    );
    book.settle();
    println!(
        "the ledger confirms, held for good   {}",
        registrar.settle(&mut book)?
    );
    println!(
        "validator reads a final entry        {}",
        reader.read_ledger(&registrar_key, &book)?
    );
    println!(
        "validator holds the event            {}",
        reader.kel(backed.pre()).is_some()
    );

    // The crate chooses no ledger. Any ledger behind its two traits is run against the rules.
    let checked = ledger::check(&mut Memory::new(), "chapter 5")?;
    println!(
        "a ledger checked against the rules   {} final, {} pending",
        checked.finals, checked.pending
    );
    Ok(())
}
