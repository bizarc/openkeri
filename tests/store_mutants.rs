//! Tests that kill the mutants of `src/store.rs` that no other test caught (test plan 3.2). Each
//! test holds the code to one behaviour that a mutant of it changes. Every mutant of the file
//! is caught, so the list of equivalents at the end is empty.

use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::{self, Registries, Transaction};
use openkeri::said::Kind;
use openkeri::store::{Change, Memory, Persist, Reader, Saved, Scoped, Shared, Store, Stored};
use serde_json::Value;

type Records = Vec<(Vec<u8>, Vec<u8>)>;

fn records(pairs: &[(&str, &str)]) -> Records {
    pairs
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

/// Four keys of table `t`, and one of table `u`.
fn batch() -> Vec<Change> {
    vec![
        Change::put("t", b"c".to_vec(), b"three".to_vec()),
        Change::put("t", b"a".to_vec(), b"one".to_vec()),
        Change::put("t", b"d".to_vec(), b"four".to_vec()),
        Change::put("t", b"b".to_vec(), b"two".to_vec()),
        Change::put("u", b"b".to_vec(), b"other".to_vec()),
    ]
}

/// Writes the batch through `store` and reads it back through each method of the trait.
fn reads_and_writes_through<S: Store>(mut store: S) {
    store.apply(&batch()).unwrap();
    assert_eq!(store.get("t", b"b").unwrap().as_deref(), Some(&b"two"[..]));
    assert_eq!(store.get("t", b"e").unwrap(), None);
    assert_eq!(
        store.range("t", b"").unwrap(),
        records(&[("a", "one"), ("b", "two"), ("c", "three"), ("d", "four")])
    );
    assert_eq!(store.range("t", b"c").unwrap(), records(&[("c", "three")]));
    assert_eq!(
        store.page("t", b"b", 2).unwrap(),
        records(&[("b", "two"), ("c", "three")])
    );
    assert_eq!(store.page("u", b"", 5).unwrap(), records(&[("b", "other")]));
    store.apply(&[Change::delete("t", b"a".to_vec())]).unwrap();
    assert_eq!(store.get("t", b"a").unwrap(), None);
}

/// A store with only the methods a store must have, so `page` is the trait's own.
struct Plain(Memory);

impl Store for Plain {
    fn get(&self, table: &str, key: &[u8]) -> openkeri::Result<Option<Vec<u8>>> {
        self.0.get(table, key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> openkeri::Result<Records> {
        self.0.range(table, prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> openkeri::Result<()> {
        self.0.apply(changes)
    }
}

#[test]
fn the_default_page_starts_at_its_key_and_stops_at_its_limit() {
    let mut store = Plain(Memory::new());
    store.apply(&batch()).unwrap();
    assert_eq!(
        store.page("t", b"b", 2).unwrap(),
        records(&[("b", "two"), ("c", "three")])
    );
    // A key that is not held starts the page at the next key that is.
    assert_eq!(
        store.page("t", b"bb", 5).unwrap(),
        records(&[("c", "three"), ("d", "four")])
    );
    assert_eq!(store.page("t", b"e", 5).unwrap(), Records::new());
    assert_eq!(store.page("none", b"", 5).unwrap(), Records::new());
    reads_and_writes_through(Plain(Memory::new()));
}

#[test]
fn a_boxed_store_is_the_store_it_holds() {
    reads_and_writes_through(Box::new(Memory::new()));
    let boxed: Box<dyn Store> = Box::new(Memory::new());
    reads_and_writes_through(boxed);
    // The box writes to the store it holds.
    let mut boxed = Box::new(Memory::new());
    Store::apply(&mut boxed, &batch()).unwrap();
    assert_eq!(boxed.len(), 5);
}

#[test]
fn a_borrowed_store_is_the_store_it_borrows() {
    let mut memory = Memory::new();
    reads_and_writes_through(&mut memory);
    // Written through the borrow: the batch, less the key deleted.
    assert_eq!(memory.len(), 4);
    assert_eq!(
        memory.get("t", b"d").unwrap().as_deref(),
        Some(&b"four"[..])
    );
    let mut plain = Plain(Memory::new());
    reads_and_writes_through(&mut plain);
    assert_eq!(plain.0.len(), 4);
}

#[test]
fn a_scoped_store_reads_and_writes_its_own_tables() {
    let mut memory = Memory::new();
    reads_and_writes_through(Scoped::new(&mut memory, "s"));
    assert_eq!(memory.tables().collect::<Vec<_>>(), ["s/t", "s/u"]);
    assert_eq!(
        memory.get("s/t", b"b").unwrap().as_deref(),
        Some(&b"two"[..])
    );
    // Another scope of the same store sees none of it.
    let other = Scoped::new(&mut memory, "o");
    assert_eq!(other.get("t", b"b").unwrap(), None);
    assert_eq!(other.page("t", b"", 5).unwrap(), Records::new());
}

#[test]
fn a_reader_shows_its_name_and_nothing_of_its_store() {
    let reader = Reader::of(&Shared::new(Memory::new()));
    assert_eq!(format!("{reader:?}"), "Reader");
}

#[test]
fn a_cache_shows_what_it_holds_and_its_limit() {
    let fresh = format!("{:?}", Registries::new());
    assert!(fresh.contains("Cache { held: {}, limit: None }"), "{fresh}");
    let through = Registries::open_through(&Shared::new(Memory::new()), &Log::new(), 3).unwrap();
    assert!(
        format!("{through:?}").contains("Cache { held: {}, limit: Some(3) }"),
        "{through:?}"
    );
}

#[test]
fn what_was_read_from_the_store_is_not_owed_to_it() {
    let mut memory = Memory::new();
    memory.apply(&batch()).unwrap();
    let mut saved = Saved::default();
    saved.read("t", &memory).unwrap();
    // The same records again owe nothing; a changed one is put, and one gone is deleted.
    assert_eq!(
        saved.diff(
            "t",
            records(&[("a", "one"), ("b", "two"), ("c", "three"), ("d", "four")])
        ),
        Vec::new()
    );
    assert_eq!(
        saved.diff("t", records(&[("a", "one"), ("b", "TWO"), ("c", "three")])),
        vec![
            Change::put("t", b"b".to_vec(), b"TWO".to_vec()),
            Change::delete("t", b"d".to_vec()),
        ]
    );
}

/// A state machine that owes its store the changes it was given.
#[derive(Debug, Default)]
struct Owes(Vec<Change>);

impl Persist for Owes {
    fn changes(&mut self, _saved: &mut Saved) -> openkeri::Result<Vec<Change>> {
        Ok(std::mem::take(&mut self.0))
    }
}

#[test]
fn two_states_in_one_store_write_the_changes_of_both() {
    let first = Owes(vec![Change::put("t", b"a".to_vec(), b"one".to_vec())]);
    let second = Owes(vec![Change::put("u", b"b".to_vec(), b"two".to_vec())]);
    let stored = Stored::new((first, second), Memory::new()).unwrap();
    assert_eq!(stored.store().len(), 2);
    assert_eq!(
        stored.store().get("t", b"a").unwrap().as_deref(),
        Some(&b"one"[..])
    );
    assert_eq!(
        stored.store().get("u", b"b").unwrap().as_deref(),
        Some(&b"two"[..])
    );
}

#[test]
fn a_flush_writes_what_was_changed_in_place() {
    let mut stored = Stored::new(Owes::default(), Memory::new()).unwrap();
    stored
        .held_mut()
        .0
        .push(Change::put("t", b"a".to_vec(), b"one".to_vec()));
    assert!(stored.store().is_empty());
    stored.flush().unwrap();
    assert_eq!(
        stored.store().get("t", b"a").unwrap().as_deref(),
        Some(&b"one"[..])
    );
}

// ---- the cache of registries read through a store ----

const DT: &str = "2021-01-01T00:00:00.000000+00:00";
const CREDENTIAL: &str = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: Event) -> Message {
    let signature = signer(1).sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// An issuer that anchors data one interaction event at a time.
struct Issuer {
    pre: String,
    sn: u128,
    prior: String,
}

impl Issuer {
    /// Anchors `data` in the issuer's log with its next interaction event.
    fn anchor(&mut self, data: Vec<Value>, log: &mut Log) {
        self.sn += 1;
        let ixn = interact(&self.pre, self.sn, &self.prior, data).unwrap();
        self.prior = ixn.said().to_string();
        log.process(signed(ixn)).unwrap();
    }
}

/// An issuer's log, with an interaction event anchoring each of `count` registry inceptions,
/// and the inceptions in the order of their digests.
fn issuer_with_registries(count: u8) -> (Log, Issuer, Vec<Transaction>) {
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    let mut issuer = Issuer {
        pre: icp.pre().to_string(),
        sn: 0,
        prior: icp.said().to_string(),
    };
    let mut log = Log::new();
    log.process(signed(icp)).unwrap();
    let mut rips = Vec::new();
    for n in 0..count {
        let nonce = format!("0ABhY2Rjc3BlY3dvcmtyYXc{n}");
        let rip = registry::incept(&issuer.pre, &nonce, DT, Format::v2(Kind::Json)).unwrap();
        issuer.anchor(vec![rip.anchor().unwrap()], &mut log);
        rips.push(rip);
    }
    rips.sort_by(|a, b| a.said().cmp(b.said()));
    (log, issuer, rips)
}

/// Writes what the registries owe their store.
fn write(registries: &mut Registries, store: &mut Shared<Memory>) {
    let changes = registries.changes(&mut Saved::default()).unwrap();
    store.apply(&changes).unwrap();
}

/// Whether a registry is in memory, which its form shows.
fn resident(registries: &Registries, rd: &str) -> bool {
    format!("{registries:?}").contains(&format!("{rd:?}: Registry"))
}

#[test]
fn a_registry_in_memory_is_changed_there_and_not_read_back() {
    let (mut log, mut issuer, rips) = issuer_with_registries(1);
    let store = Shared::new(Memory::new());
    let mut registries = Registries::open_through(&store, &log, 4).unwrap();
    registries.process(rips[0].clone(), &log).unwrap();
    let rd = rips[0].said();
    let upd =
        registry::update(rd, 1, rd, DT, CREDENTIAL, "issued", Format::v2(Kind::Json)).unwrap();
    issuer.anchor(vec![upd.anchor().unwrap()], &mut log);
    // The store holds nothing of the registry: it is in memory, and changed there.
    registries.process(upd, &log).unwrap();
    assert_eq!(
        registries.registry(rd).unwrap().unwrap().events().count(),
        2
    );
}

#[test]
fn the_registry_taken_in_last_stays_in_memory() {
    let (log, _, rips) = issuer_with_registries(2);
    let (lower, higher) = (&rips[0], &rips[1]);
    let mut store = Shared::new(Memory::new());
    let mut registries = Registries::open_through(&store, &log, 1).unwrap();
    // The registry with the higher digest is taken in first, so it is the older.
    registries.process(higher.clone(), &log).unwrap();
    write(&mut registries, &mut store);
    registries.process(lower.clone(), &log).unwrap();
    write(&mut registries, &mut store);
    // Taking in an event held already trims the registries to the limit.
    registries.process(lower.clone(), &log).unwrap();
    assert_eq!(registries.in_memory(), 1);
    assert!(resident(&registries, lower.said()));
    assert!(!resident(&registries, higher.said()));
}

#[test]
fn the_registry_changed_last_stays_in_memory() {
    let (mut log, mut issuer, rips) = issuer_with_registries(3);
    let (a, b, c) = (&rips[0], &rips[1], &rips[2]);
    let mut store = Shared::new(Memory::new());
    let mut registries = Registries::open_through(&store, &log, 2).unwrap();
    registries.process(a.clone(), &log).unwrap();
    write(&mut registries, &mut store);
    registries.process(b.clone(), &log).unwrap();
    write(&mut registries, &mut store);
    // `a`, the lower digest, is changed after `b` was taken in, so `b` is the older.
    let rd = a.said();
    let upd =
        registry::update(rd, 1, rd, DT, CREDENTIAL, "issued", Format::v2(Kind::Json)).unwrap();
    issuer.anchor(vec![upd.anchor().unwrap()], &mut log);
    registries.process(upd, &log).unwrap();
    write(&mut registries, &mut store);
    registries.process(c.clone(), &log).unwrap();
    write(&mut registries, &mut store);
    registries.process(c.clone(), &log).unwrap();
    assert_eq!(registries.in_memory(), 2);
    assert!(resident(&registries, a.said()));
    assert!(!resident(&registries, b.said()));
    assert!(resident(&registries, c.said()));
}

// Mutants of src/store.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main 0790646).
//
// None: the 80 that survived before are caught by the tests above.
