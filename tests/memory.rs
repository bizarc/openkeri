//! What a state read through its store holds in memory does not follow the length of a log, the
//! size of a registry or the count of records: it is bounded by the limit the state was opened
//! with. A counting allocator measures it, so this file is a test binary of its own, with one
//! test in it: another running beside it would be counted too.
//!
//! What the store itself allocates is left out. The store here is in memory, standing for a
//! file, and it grows with what is written to it, as a file does.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, Ordering};

use openkeri::endpoint::Endpoints;
use openkeri::event::{
    incept, interact, rotate, seal, Event, Format, Inception, Message, Rotation,
};
use openkeri::kel::{Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::Mailbox;
use openkeri::observer::Observer;
use openkeri::routed::Heading;
use openkeri::said::Kind;
use openkeri::store::{Change, Memory, Persist, Shared, Store, Stored};
use openkeri::threshold::Threshold;
use openkeri::watch::Watcher;
use openkeri::witness::{Witness, Witnessed};
use openkeri::{registry, tel, Result};
use serde_json::{json, Value};

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const NONCE: &str = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";

// ---- the allocator ----

/// Bytes allocated and not yet freed, less those allocated by the store.
static LIVE: AtomicIsize = AtomicIsize::new(0);

thread_local! {
    /// Whether this thread is inside the store.
    static STORING: Cell<bool> = const { Cell::new(false) };
}

/// The system's allocator, with a word before each allocation that says whether it is counted.
struct Counting;

const WORD: usize = 16;

/// The bytes before an allocation: the word, and what its alignment asks for.
fn head(layout: Layout) -> usize {
    layout.align().max(WORD)
}

fn padded(layout: Layout) -> Layout {
    Layout::from_size_align(layout.size() + head(layout), head(layout)).unwrap()
}

// SAFETY: each block is the system's, longer by a head that is a multiple of the alignment
// asked for and holds the word; `dealloc` gives back the same block and layout.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let block = System.alloc(padded(layout));
        if block.is_null() {
            return block;
        }
        let counted = !STORING.try_with(Cell::get).unwrap_or(true);
        let at = block.add(head(layout));
        at.sub(WORD).cast::<usize>().write(usize::from(counted));
        if counted {
            LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        at
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if at.sub(WORD).cast::<usize>().read() == 1 {
            LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        }
        System.dealloc(at.sub(head(layout)), padded(layout));
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// A store whose own memory is not counted. What it gives a caller is.
#[derive(Clone, Default)]
struct Disk(Shared<Memory>);

fn quietly<T>(work: impl FnOnce() -> T) -> T {
    STORING.with(|s| s.set(true));
    let done = work();
    STORING.with(|s| s.set(false));
    done
}

type Records = Vec<(Vec<u8>, Vec<u8>)>;

/// A copy made on the caller's side, and the store's own let go.
fn handed<T: Clone>(from: Result<T>) -> Result<T> {
    let copy = from.clone();
    quietly(|| drop(from));
    copy
}

impl Store for Disk {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        handed(quietly(|| self.0.get(table, key)))
    }
    fn range(&self, table: &str, prefix: &[u8]) -> Result<Records> {
        handed(quietly(|| self.0.range(table, prefix)))
    }
    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Records> {
        handed(quietly(|| self.0.page(table, from, limit)))
    }
    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        quietly(|| self.0.apply(changes))
    }
}

// ---- the parties ----

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// An identifier that rotates between two keys, each committed to by the event before.
struct Party {
    keys: [Signer; 2],
    turn: usize,
    pre: String,
    sn: u128,
    prior: String,
    witnesses: usize,
}

impl Party {
    fn new(n: u8, witnesses: Vec<String>) -> (Self, Message) {
        let keys = [signer(n), signer(n + 100)];
        let count = witnesses.len();
        let icp = incept(&Inception {
            witness_threshold: count as u64,
            witnesses,
            ..Inception::single(&keys[0].public_key(), &key_digest(&keys[1].public_key()))
        })
        .unwrap();
        let party = Self {
            pre: icp.pre().into(),
            sn: 0,
            prior: icp.said().into(),
            turn: 0,
            witnesses: count,
            keys,
        };
        let message = signed(icp, &party.keys[0]);
        (party, message)
    }

    fn interact(&mut self, seals: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, seals).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        signed(ixn, &self.keys[self.turn])
    }

    /// A rotation at `sn` after the event with the digest `prior`.
    fn rotate(&mut self, sn: u128, prior: &str) -> Message {
        let (old, new) = (self.turn, 1 - self.turn);
        let rot = rotate(&Rotation {
            pre: self.pre.clone(),
            sn,
            prior: prior.into(),
            keys: vec![self.keys[new].public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&self.keys[old].public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: self.witnesses as u64,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        self.turn = new;
        self.sn = sn;
        self.prior = rot.said().into();
        signed(rot, &self.keys[new])
    }
}

fn through<T: Persist>(load: impl FnOnce(&Disk) -> Result<T>) -> Stored<T, Disk> {
    Stored::open(Disk::default(), load).unwrap()
}

/// How many items a state of each kind is measured at, and the most bytes it may grow by for
/// each between the two: 8, which is less than anything kept for each would take. A debug build
/// signs and verifies too slowly for that many. With fewer, what a state keeps up to a limit is
/// not full yet at the first count, such as the 1,024 events a witness has to tell its peers, and
/// the bound leaves room for it.
const COUNTS: (usize, usize, usize) = match cfg!(debug_assertions) {
    true => (300, 700, 1_536),
    false => (2_000, 10_000, 8),
};
const FEW: usize = COUNTS.0;
const MANY: usize = COUNTS.1;

/// The logs or registries a state may keep in memory.
const LIMIT: usize = 4;

/// Gives a state `MANY` items, and the bytes it grew by after the first `FEW`.
fn growth(mut add: impl FnMut(usize)) -> isize {
    (0..FEW).for_each(&mut add);
    let before = LIVE.load(Ordering::Relaxed);
    (FEW..MANY).for_each(&mut add);
    LIVE.load(Ordering::Relaxed) - before
}

fn log_with(party: Message) -> Stored<Log, Disk> {
    let mut log = through(|s| Log::open_through(s, LIMIT));
    log.update(|l| l.process(party)).unwrap().unwrap();
    log
}

/// One log of interactions that each anchor a seal, with a rotation every tenth event.
fn events() -> isize {
    let (mut party, icp) = Party::new(1, vec![]);
    let mut log = log_with(icp);
    growth(|n| {
        let next = match n % 10 {
            9 => {
                let prior = party.prior.clone();
                party.rotate(party.sn + 1, &prior)
            }
            _ => party.interact(vec![json!({ "n": n })]),
        };
        let taken = log.update(|l| l.process(next)).unwrap().unwrap();
        assert_eq!(taken, Outcome::Accepted);
    })
}

/// One log whose interactions are superseded, each by a rotation in its place.
fn superseded() -> isize {
    let (mut party, icp) = Party::new(2, vec![]);
    let mut log = log_with(icp);
    growth(|n| {
        let prior = party.prior.clone();
        let (next, expected) = match n % 2 {
            0 => (party.interact(vec![]), Outcome::Accepted),
            _ => {
                let before = log.kel(&party.pre).unwrap().state().unwrap().clone();
                assert_eq!(before.said, prior);
                let sn = party.sn;
                // The event before the interaction is the one its `p` names.
                let under = PRIOR.with(|p| p.borrow().clone());
                (party.rotate(sn, &under), Outcome::Recovered(1))
            }
        };
        if n % 2 == 0 {
            PRIOR.with(|p| *p.borrow_mut() = prior);
        }
        assert_eq!(log.update(|l| l.process(next)).unwrap().unwrap(), expected);
    })
}

thread_local! {
    static PRIOR: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// One log with many second versions of one event, and the evidence a watcher keeps of each.
fn forks() -> isize {
    let (mut party, icp) = Party::new(3, vec![]);
    let mut watcher = through(|s| Watcher::open_through(None, s, LIMIT));
    let prior = party.prior.clone();
    let first = party.interact(vec![]);
    for message in [icp, first] {
        watcher.update(|w| w.see(message)).unwrap().unwrap();
    }
    growth(|n| {
        let other = interact(&party.pre, 1, &prior, vec![json!({ "n": n })]).unwrap();
        let other = signed(other, &party.keys[0]);
        let seen = watcher.update(|w| w.see(other)).unwrap().unwrap();
        assert_eq!(seen, Outcome::Duplicitous);
    })
}

/// A witness that receipts one log's events and tells its peers.
fn witnessed() -> isize {
    let keys: Vec<Signer> = (50..53u8)
        .map(|n| Signer::from_seed(&[n; 32], false))
        .collect();
    let names = keys.iter().map(Signer::public_key).collect();
    let (mut party, icp) = Party::new(4, names);
    let key = Signer::from_seed(&[50; 32], false);
    let mut witness = through(|s| Witness::open_through(key, s, LIMIT));
    let mut next = Some(icp);
    growth(|_| {
        let event = next.take().unwrap_or_else(|| party.interact(vec![]));
        let given = witness.update(|w| w.witness(event, Source::Local)).unwrap();
        assert!(matches!(given, Ok(Witnessed::Receipt(_))));
        witness.update(|w| w.gossip(usize::MAX)).unwrap().unwrap();
    })
}

/// Many logs, each of its inception alone. A log keeps the name of each.
fn identifiers() -> isize {
    let mut log = through(|s| Log::open_through(s, LIMIT));
    growth(|n| {
        let mut seed = [9; 32];
        seed[..8].copy_from_slice(&(n as u64).to_be_bytes());
        let key = Signer::from_seed(&seed, true);
        let next = key_digest(&key.public_key());
        let icp = incept(&Inception::single(&key.public_key(), &next)).unwrap();
        log.update(|l| l.process(signed(icp, &key)))
            .unwrap()
            .unwrap();
    })
}

/// The entries a registrar's ledger holds.
fn anchored() -> isize {
    let mut log = through(|s| Log::open_through(s, LIMIT));
    growth(|n| {
        let said = format!("EEvent{n:038}");
        log.update(|l| l.anchored_on_ledger("ESomeone", &said, "BRegistrar"))
            .unwrap()
            .unwrap();
    })
}

const BATCH: usize = 100;

/// One registry of keripy's kind with many credentials.
fn credentials() -> isize {
    let (mut party, icp) = Party::new(5, vec![]);
    let mut held = through(|s| Observer::open_through(s, LIMIT));
    held.update(|o| o.log.process(icp)).unwrap().unwrap();
    let vcp = tel::registry_incept(&party.pre, NONCE).unwrap();
    let ixn = party.interact(vec![seal(vcp.pre(), 0, vcp.said())]);
    held.update(|o| o.log.process(ixn)).unwrap().unwrap();
    held.update(|o| o.tel.process(vcp.clone(), &o.log))
        .unwrap()
        .unwrap();
    let mut batch: Vec<Event> = Vec::new();
    growth(|n| {
        let id = format!("ECredential{n:033}");
        batch.push(tel::issue(&id, vcp.pre(), DT).unwrap());
        if batch.len() < BATCH {
            return;
        }
        let seals = batch.iter().map(|e| seal(e.pre(), 0, e.said())).collect();
        let ixn = party.interact(seals);
        held.update(|o| o.log.process(ixn)).unwrap().unwrap();
        for iss in std::mem::take(&mut batch) {
            held.update(|o| o.tel.process(iss, &o.log))
                .unwrap()
                .unwrap();
        }
    })
}

/// Registries of the ACDC specification: one with many events where `one`, else many, each
/// with its inception alone, as an issuer keeps one for each credential.
fn states(one: bool) -> isize {
    let format = Format::v2(Kind::Json);
    let (mut party, icp) = Party::new(6, vec![]);
    let mut held = through(|s| Observer::open_through(s, LIMIT));
    held.update(|o| o.log.process(icp)).unwrap().unwrap();
    let mut batch: Vec<registry::Transaction> = Vec::new();
    let mut last: Option<registry::Transaction> = None;
    growth(|n| {
        let event = match &last {
            Some(last) if one => {
                let td = format!("ECredential{n:033}");
                registry::update(
                    last.registry(),
                    last.sn() + 1,
                    last.said(),
                    DT,
                    &td,
                    "issued",
                    format,
                )
            }
            _ => registry::incept(&party.pre, &format!("0ABhY2Rjc3BlY3dvcm{n:06}"), DT, format),
        }
        .unwrap();
        last = Some(event.clone());
        batch.push(event);
        if batch.len() < BATCH {
            return;
        }
        let ixn = party.interact(batch.iter().map(|e| e.anchor().unwrap()).collect());
        held.update(|o| o.log.process(ixn)).unwrap().unwrap();
        for event in std::mem::take(&mut batch) {
            held.update(|o| o.registries.process(event, &o.log))
                .unwrap()
                .unwrap();
        }
    })
}

/// The signed replies one identifier gave.
fn records() -> isize {
    let log = Log::new();
    let key = Signer::from_seed(&[7; 32], false);
    let pre = key.public_key();
    let mut held = through(|s| Endpoints::open_through(s, &log));
    growth(|n| {
        let heading = Heading {
            sender: &pre,
            dt: DT,
            route: "",
        };
        let role = format!("role{n}");
        let reply = Endpoints::role_reply(heading, &pre, &role, &pre, true, Format::V1).unwrap();
        let signature = key.sign(&reply.raw);
        let mut reply = Message::new(reply, vec![]);
        reply.receipts.push((pre.clone(), signature));
        held.update(|e| e.process(&reply, &log)).unwrap().unwrap();
    })
}

/// The messages a mailbox keeps for one recipient.
fn messages() -> isize {
    let mut held = through(Mailbox::open_through);
    growth(|n| {
        let message = format!("{{\"message\": {n}}}");
        held.update(|m| m.put_at("ERecipient", "/receipt", message.as_bytes(), DT))
            .unwrap()
            .unwrap();
    })
}

/// The most a state may grow by while it takes `MANY - FEW` more items.
const BOUND: isize = (COUNTS.2 * (MANY - FEW)) as isize;

#[test]
fn a_state_read_through_its_store_does_not_grow_with_what_it_holds() {
    type Kind = (&'static str, fn() -> isize);
    let kinds: [Kind; 10] = [
        ("events of a log", events),
        ("superseded events", superseded),
        ("forks and their evidence", forks),
        ("events witnessed", witnessed),
        ("ledger entries", anchored),
        ("credentials of a registry", credentials),
        ("events of a specification registry", || states(true)),
        ("specification registries", || states(false)),
        ("signed replies", records),
        ("mailbox messages", messages),
    ];
    let mut over = Vec::new();
    for (kind, measure) in kinds {
        let grew = measure();
        println!(
            "{kind}: {grew} bytes from {FEW} to {MANY}, {} each",
            grew / (MANY - FEW) as isize
        );
        if grew > BOUND {
            over.push(kind);
        }
    }
    assert!(over.is_empty(), "these grow with what is held: {over:?}");

    // An identifier is the one thing that takes memory for as long as it is held.
    let each = identifiers() / (MANY - FEW) as isize;
    println!("identifiers: {each} bytes each");
    assert!(
        each <= 256.max(COUNTS.2 as isize),
        "{each} bytes an identifier"
    );
}
