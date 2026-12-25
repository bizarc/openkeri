//! The file store holds what the store in memory holds, keeps it across a
//! close, and takes a batch whole.

use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::store::{Change, Memory, Scoped, Store, Stored};
use openkeri_store::{seal_path, File};

/// A path for one test's file, removed with its seal when the test ends.
struct Temp(std::path::PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("openkeri-store-{name}-{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(seal_path(&path));
        Self(path)
    }

    fn seal(&self) -> std::path::PathBuf {
        seal_path(&self.0)
    }

    /// Puts a store's bytes and a seal's bytes here.
    fn holding(name: &str, store: &[u8], seal: &[u8]) -> Self {
        let temp = Self::new(name);
        std::fs::write(&temp.0, store).unwrap();
        std::fs::write(temp.seal(), seal).unwrap();
        temp
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.seal());
    }
}

/// A store and its seal after each commit of one key, as a killed process leaves them: never
/// closed. They are read while the store is open, but on Windows, which locks an open file, a
/// process of its own makes each commit and stops without closing the store. That is not done
/// everywhere because Miri, which runs these tests on Linux, starts no process.
fn left_open<const N: usize>(name: &str, commits: [(&str, &str); N]) -> [(Vec<u8>, Vec<u8>); N] {
    let temp = Temp::new(name);
    let read = || {
        (
            std::fs::read(&temp.0).unwrap(),
            std::fs::read(temp.seal()).unwrap(),
        )
    };
    if cfg!(windows) {
        return commits.map(|(key, value)| {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "one_commit_by_a_process_that_stops"])
                .env("OPENKERI_STORE_LEFT", &temp.0)
                .env("OPENKERI_STORE_COMMIT", format!("{key}={value}"))
                .status()
                .unwrap();
            // The code it stops with once it has made the commit.
            assert_eq!(status.code(), Some(7));
            read()
        });
    }
    let mut file = File::open(&temp.0).unwrap();
    let left = commits.map(|(key, value)| {
        file.apply(&[Change::put("t", key.into(), value.into())])
            .unwrap();
        read()
    });
    std::mem::forget(file);
    left
}

#[test]
#[ignore = "run by left_open on Windows, as a process of its own"]
fn one_commit_by_a_process_that_stops() {
    let (Some(path), Ok(commit)) = (
        std::env::var_os("OPENKERI_STORE_LEFT"),
        std::env::var("OPENKERI_STORE_COMMIT"),
    ) else {
        return;
    };
    let (key, value) = commit.split_once('=').unwrap();
    let mut file = File::open(path).unwrap();
    file.apply(&[Change::put("t", key.into(), value.into())])
        .unwrap();
    // Nothing is dropped, so the store is not closed.
    std::process::exit(7);
}

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

#[test]
fn the_file_holds_what_the_store_in_memory_holds() {
    let temp = Temp::new("parity");
    let mut file = File::open(&temp.0).unwrap();
    let mut memory = Memory::new();
    assert_eq!(file.get("t", b"a").unwrap(), None);
    assert!(file.range("t", b"").unwrap().is_empty());
    assert!(file.tables().unwrap().is_empty());
    let batches = [
        vec![
            Change::put("t", b"b\x002".to_vec(), b"two".to_vec()),
            Change::put("t", b"a".to_vec(), vec![0, 255, b'\n']),
            Change::put("t", b"b\x001".to_vec(), Vec::new()),
            Change::put("u", b"a".to_vec(), b"other".to_vec()),
        ],
        vec![
            Change::put("t", b"a".to_vec(), b"again".to_vec()),
            Change::delete("t", b"b\x002".to_vec()),
            Change::delete("t", b"never".to_vec()),
            Change::delete("none", b"a".to_vec()),
            Change::put("t", b"c".to_vec(), b"three".to_vec()),
        ],
    ];
    for batch in &batches {
        file.apply(batch).unwrap();
        memory.apply(batch).unwrap();
        for table in ["t", "u", "none"] {
            for prefix in [&b""[..], b"b", b"b\x00", b"z"] {
                assert_eq!(
                    file.range(table, prefix).unwrap(),
                    memory.range(table, prefix).unwrap(),
                    "{table}"
                );
            }
            assert_eq!(
                file.get(table, b"a").unwrap(),
                memory.get(table, b"a").unwrap()
            );
        }
    }
    assert_eq!(file.tables().unwrap(), ["none", "t", "u"]);
    // A clone is the same file.
    let mut other = file.clone();
    other
        .apply(&[Change::put("t", b"d".to_vec(), b"four".to_vec())])
        .unwrap();
    assert_eq!(file.get("t", b"d").unwrap().as_deref(), Some(&b"four"[..]));
}

#[test]
fn two_logs_share_a_file_and_come_back_after_a_close() {
    let temp = Temp::new("log");
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    let pre = icp.pre().to_string();
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    {
        let file = File::open(&temp.0).unwrap();
        // While the file is held, a second open is refused.
        assert!(File::open(&temp.0).is_err());
        let mut log = Stored::open(file.clone(), |store| Log::open(store)).unwrap();
        let taken = log
            .update(|l| l.process(signed(icp.clone(), &signer(1))))
            .unwrap();
        assert_eq!(taken.unwrap(), Outcome::Accepted);
        // A second holder keeps its tables under a scope of its own in the same file.
        let mut watcher =
            Stored::open(Scoped::new(file, "watcher"), |store| Log::open(store)).unwrap();
        for event in [&icp, &ixn] {
            watcher
                .update(|l| l.process(signed(event.clone(), &signer(1))))
                .unwrap()
                .unwrap();
        }
    }

    // The file was closed with its holders. Opened again, each log verifies and holds what it
    // held: one event in the first, two in the watcher's.
    let file = File::open(&temp.0).unwrap();
    assert_eq!(file.tables().unwrap(), ["kel.event", "watcher/kel.event"]);
    let mut log = Stored::open(file.clone(), |store| Log::open(store)).unwrap();
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 0);
    let watcher = Log::open(&Scoped::new(file.clone(), "watcher")).unwrap();
    assert_eq!(watcher.kel(&pre).unwrap().state().unwrap().sn, 1);
    // The log goes on from where it was.
    log.update(|l| l.process(signed(ixn.clone(), &signer(1))))
        .unwrap()
        .unwrap();
    assert_eq!(
        log.kel(&pre).unwrap().first_seen(ixn.said()).unwrap(),
        Some(1)
    );
    assert_eq!(file.range("kel.event", b"").unwrap().len(), 2);

    // A stored event changed in the file: the log does not open.
    let mut file = file;
    let (key, mut value) = file.range("kel.event", b"").unwrap().remove(1);
    let last = value.len() - 3;
    value[last] = if value[last] == b'A' { b'B' } else { b'A' };
    file.apply(&[Change::put("kel.event", key, value)]).unwrap();
    assert!(Log::open(&file).is_err());
}

/// Finding 8 of the fuzzing (`redb_file`, 18 December 2026): redb reached `unreachable!()` while
/// listing the tables of a damaged file, and a debug-only check panicked on another, so a store
/// file damaged on disk stopped the process that opened it. Each open now checks the file, and a
/// damaged one is refused with an error. The inputs are the fuzzer's own, under `fuzz/findings/`.
#[test]
fn a_damaged_file_is_refused_without_a_panic() {
    let findings =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz/findings/redb_file");
    for name in [
        "redb-unreachable-in-list-tables-on-a-damaged-file",
        "redb-debug-check-panics-on-a-damaged-file",
    ] {
        let damaged = std::fs::read(findings.join(name)).expect("the reproducer");
        let path = Temp::new(name);
        std::fs::write(&path.0, damaged).expect("a copy");
        let refused = File::open(&path.0).expect_err(name);
        assert!(refused.0.contains("open its file"), "{name}: {refused}");
    }
}

/// Test plan 5.3 (21 December 2026): a store that a killed process left, then damaged in its
/// latest commit, opened with the commit before it, and so without the last batch it had
/// written. redb marks a file that its writer has open as one to repair; its repair took a
/// latest commit that failed its checksum, written in one phase, for one a crash tore before it
/// was answered. The seal beside the store has counted that commit, so the store is refused.
#[test]
fn a_damaged_latest_commit_is_refused_and_never_rolled_back() {
    // As a killed process leaves it: never closed, so still marked to be repaired.
    let (_, _, left, seal) = two_commits("rollback");

    // A copy as left opens whole.
    let whole = Temp::holding("rollback-whole", &left, &seal);
    let opened = File::open(&whole.0).unwrap();
    assert_eq!(opened.get("t", b"b").unwrap(), Some(b"second".to_vec()));
    drop(opened);

    // redb's header: the god byte at 9, whose lowest bit names the slot of the latest commit,
    // and two commit slots of 128 bytes from 64, each with a checksum over itself. One bit
    // flipped in the latest slot.
    let latest = 64 + 128 * usize::from(left[9] & 1);
    for at in [latest + 8, latest + 64, latest + 127] {
        let mut damaged = left.clone();
        damaged[at] ^= 0x10;
        let copy = Temp::holding("rollback-damaged", &damaged, &seal);
        match File::open(&copy.0) {
            Err(refused) => assert!(
                refused.0.contains("open its file") || refused.0.contains("rolled back"),
                "{refused}"
            ),
            Ok(opened) => panic!(
                "a damaged latest commit at byte {at} was opened, holding b = {:?}",
                opened.get("t", b"b").unwrap()
            ),
        }
    }
}

/// Test plan 5.3 (21 December 2026): a store cut to nothing opened as a new, empty store, so a
/// witness started on it had forgotten every event it had receipted, and served none of them
/// without a word. redb makes a new database in an empty file. A store is now made under
/// another name and moved into place whole, so an empty file at the path is never one that is
/// being made, and it is refused.
#[test]
fn a_store_cut_to_nothing_is_refused_and_not_made_again() {
    let temp = Temp::new("emptied");
    let mut file = File::open(&temp.0).unwrap();
    file.apply(&[Change::put("t", b"a".to_vec(), b"held".to_vec())])
        .unwrap();
    drop(file);
    std::fs::write(&temp.0, b"").unwrap();
    let refused = File::open(&temp.0).expect_err("an empty file is not a store");
    assert!(refused.0.contains("open its file"), "{refused}");
    // A store is still made where there is no file.
    let made = Temp::new("made");
    let file = File::open(&made.0).unwrap();
    assert!(file.tables().unwrap().is_empty());
}

/// Two commits, and copies of the store and its seal after each, never closed.
fn two_commits(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let [(first, first_seal), (second, second_seal)] =
        left_open(name, [("a", "first"), ("b", "second")]);
    (first, first_seal, second, second_seal)
}

/// Test plan 5.3 (21 December 2026): an older copy of the store, put in its place, opened and
/// was served, without what was written after it. A seal beside the store now counts its
/// commits, and a store with fewer than its seal is refused. An older copy of both the store
/// and its seal, put back together, still opens: that is out of reach of the files alone.
#[test]
fn an_older_copy_of_the_store_is_refused_as_rolled_back() {
    let (first, first_seal, _, second_seal) = two_commits("older");
    let copy = Temp::holding("older-copy", &first, &second_seal);
    let refused = File::open(&copy.0).expect_err("an older copy");
    assert!(refused.0.contains("rolled back"), "{refused}");
    // Both put back: a sound store and seal of the earlier state.
    let both = Temp::holding("older-both", &first, &first_seal);
    let opened = File::open(&both.0).unwrap();
    assert_eq!(opened.get("t", b"b").unwrap(), None);
}

/// The seal is not synced at each commit, so a power cut may leave it any number of commits
/// behind a store that is whole. That store opens, with everything, and its seal is brought up:
/// refusing it would lock out a sound store.
#[test]
fn a_seal_left_behind_by_a_power_cut_is_brought_up() {
    let temp = Temp::new("power");
    let mut file = File::open(&temp.0).unwrap();
    let made = std::fs::read(temp.seal()).unwrap();
    for key in [b"a", b"b", b"c"] {
        file.apply(&[Change::put("t", key.to_vec(), b"v".to_vec())])
            .unwrap();
    }
    drop(file);
    let last = std::fs::read(temp.seal()).unwrap();
    std::fs::write(temp.seal(), &made).unwrap();
    let opened = File::open(&temp.0).unwrap();
    assert!(opened.get("t", b"c").unwrap().is_some());
    assert_eq!(std::fs::read(temp.seal()).unwrap(), last);
}

/// Test plan 5.3 (21 December 2026): in a store a killed process left, the god byte's lowest
/// bit, which names the latest commit slot, flipped back. redb's repair takes the newer of two
/// whole commits, so the store opens with everything; were it to open the commit before, as it
/// does where commits are written in two phases, the seal would refuse it.
#[test]
fn the_latest_commit_slot_flipped_back_loses_nothing() {
    let (_, _, second, second_seal) = two_commits("slot");
    let mut flipped = second.clone();
    flipped[9] ^= 1;
    for (name, bytes) in [("slot-flipped", &flipped), ("slot-whole", &second)] {
        let copy = Temp::holding(name, bytes, &second_seal);
        match File::open(&copy.0) {
            Ok(opened) => assert_eq!(
                opened.get("t", b"b").unwrap(),
                Some(b"second".to_vec()),
                "{name}"
            ),
            Err(refused) => {
                assert_eq!(name, "slot-flipped");
                assert!(refused.0.contains("rolled back"), "{refused}");
            }
        }
    }
}

/// The seal's text is the one openkeri-store 0.10.0 writes and reads, and it holds the count past
/// each digit it gains.
#[test]
fn a_seal_keeps_its_form_as_the_count_grows() {
    let temp = Temp::new("digits");
    let mut file = File::open(&temp.0).unwrap();
    let first = String::from_utf8(std::fs::read(temp.seal()).unwrap()).unwrap();
    let id = first.lines().nth(1).unwrap().to_string();
    for n in 1..=101u32 {
        file.apply(&[Change::put("t", b"a".to_vec(), n.to_be_bytes().to_vec())])
            .unwrap();
        assert_eq!(
            std::fs::read(temp.seal()).unwrap(),
            format!("openkeri-store seal 1\n{id}\ncommits {n}\n").into_bytes()
        );
    }
    drop(file);
    assert!(File::open(&temp.0).is_ok());
}

/// The seal itself: one behind the store is a crash between a commit and its seal, or a power
/// cut, and is brought up; missing, another store's or not a seal at all, the store is refused.
#[test]
fn a_store_opens_only_with_its_own_seal() {
    let (first, first_seal, second, second_seal) = two_commits("seal");

    // One behind: opens, and the seal is brought up.
    let behind = Temp::holding("seal-behind", &second, &first_seal);
    drop(File::open(&behind.0).unwrap());
    assert_eq!(std::fs::read(behind.seal()).unwrap(), second_seal);

    // The seal of the store's first state, before any commit, for use as another store's.
    let made = Temp::new("seal-made");
    drop(File::open(&made.0).unwrap());
    let empty_seal = std::fs::read(made.seal()).unwrap();

    // No seal: refused, until the store is sealed again.
    let missing = Temp::holding("seal-missing", &first, b"");
    std::fs::remove_file(missing.seal()).unwrap();
    let refused = File::open(&missing.0).expect_err("no seal");
    assert!(refused.0.contains("no seal"), "{refused}");
    assert_eq!(File::seal(&missing.0).unwrap(), 1);
    let opened = File::open(&missing.0).unwrap();
    assert_eq!(opened.get("t", b"a").unwrap(), Some(b"first".to_vec()));
    drop(opened);

    // Another store's seal, and what is not a seal.
    let other = Temp::holding("seal-other", &first, &empty_seal);
    let refused = File::open(&other.0).expect_err("another store's seal");
    assert!(refused.0.contains("another store's"), "{refused}");
    for bad in [
        &b"commits 1\n"[..],
        b"",
        &first_seal[..first_seal.len() - 2],
    ] {
        let malformed = Temp::holding("seal-malformed", &first, bad);
        let refused = File::open(&malformed.0).expect_err("not a seal");
        assert!(refused.0.contains("not one this crate wrote"), "{refused}");
    }
}

/// A store removed while its seal stays is not made again, empty: that would forget it all.
#[test]
fn a_removed_store_is_not_made_again() {
    let (_, _, second, second_seal) = two_commits("removed");
    let temp = Temp::holding("removed-store", &second, &second_seal);
    std::fs::remove_file(&temp.0).unwrap();
    let refused = File::open(&temp.0).expect_err("a removed store");
    assert!(refused.0.contains("was removed"), "{refused}");
    // With the seal removed too, a new store is made.
    std::fs::remove_file(temp.seal()).unwrap();
    let made = File::open(&temp.0).unwrap();
    assert!(made.tables().unwrap().is_empty());
}

/// A store made before stores were sealed (openkeri-store 0.8 and before) is refused until it
/// is sealed once, and then opens with all it held.
#[test]
fn a_store_made_before_seals_opens_once_it_is_sealed() {
    let temp = Temp::new("before-seals");
    {
        let database = redb::Database::create(&temp.0).unwrap();
        let write = database.begin_write().unwrap();
        {
            let definition: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("t");
            let mut table = write.open_table(definition).unwrap();
            table.insert(b"a".as_slice(), b"old".as_slice()).unwrap();
        }
        write.commit().unwrap();
    }
    let refused = File::open(&temp.0).expect_err("not sealed");
    assert!(
        refused.0.contains("made before stores were sealed"),
        "{refused}"
    );
    assert_eq!(File::seal(&temp.0).unwrap(), 0);
    let mut file = File::open(&temp.0).unwrap();
    assert_eq!(file.get("t", b"a").unwrap(), Some(b"old".to_vec()));
    assert_eq!(file.tables().unwrap(), vec!["t".to_string()]);
    file.apply(&[Change::put("t", b"b".to_vec(), b"new".to_vec())])
        .unwrap();
}

/// A store's check holds while it is written and in its place, and says what is gone where its
/// file or its seal was removed.
#[test]
#[cfg(unix)]
fn a_store_that_was_removed_fails_its_check() {
    for seal in [false, true] {
        let temp = Temp::new(if seal { "check-seal" } else { "check-file" });
        let mut store = File::open(&temp.0).unwrap();
        store.check().unwrap();
        store
            .apply(&[Change::put("t", b"k".to_vec(), b"v".to_vec())])
            .unwrap();
        store.check().unwrap();
        let gone = if seal { temp.seal() } else { temp.0.clone() };
        std::fs::remove_file(&gone).unwrap();
        let why = store.check().unwrap_err().0;
        assert!(why.contains(gone.to_str().unwrap()), "{why}");
    }
}

/// A place for a backup, removed when the test ends.
struct Kept(std::path::PathBuf);

impl Kept {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "openkeri-store-{name}-{}.backup",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn put(store: &mut File, key: &str, value: &str) {
    store
        .apply(&[Change::put("t", key.into(), value.into())])
        .unwrap();
}

/// Step 11, item 1 (25 December 2026): a backup is taken from a store that is open and
/// written. It holds every table as one commit left it, and nothing written after.
#[test]
#[cfg_attr(miri, ignore = "20 MiB of records take hours under Miri")]
fn a_backup_holds_the_store_as_one_commit_left_it() {
    let (temp, kept, back) = (
        Temp::new("backup"),
        Kept::new("backup"),
        Temp::new("backup-back"),
    );
    let mut store = File::open(&temp.0).unwrap();
    // More than one batch of the backup's writes, in two tables.
    let value = vec![7u8; 1024 * 1024];
    for n in 0..20u8 {
        store
            .apply(&[
                Change::put("large", vec![n], value.clone()),
                Change::put("small", vec![n], vec![n]),
            ])
            .unwrap();
    }
    assert_eq!(store.backup(&kept.0).unwrap(), 20);
    put(&mut store, "after", "the backup");
    assert_eq!(store.position().unwrap().commits, 21);

    let position = openkeri_store::backup_position(&kept.0).unwrap();
    assert_eq!(position.id, store.position().unwrap().id);
    assert_eq!(position.commits, 20);
    // A backup is not opened as a store, with or without a seal, and is not sealed.
    let refused = File::open(&kept.0).unwrap_err().0;
    assert!(refused.contains("is a backup"), "{refused}");
    assert!(File::seal(&kept.0).unwrap_err().0.contains("is a backup"));
    assert!(!seal_path(&kept.0).exists());

    // Put back where there was no store: nothing there shows it is the latest.
    let refused = openkeri_store::restore(&kept.0, &back.0, None, false)
        .unwrap_err()
        .0;
    assert!(refused.contains("nothing at"), "{refused}");
    assert!(!back.0.exists());
    let done = openkeri_store::restore(&kept.0, &back.0, Some(&position), false).unwrap();
    assert!(done.latest);
    assert_eq!((done.commits, done.forgotten), (20, Some(0)));
    let restored = File::open(&back.0).unwrap();
    assert_eq!(restored.restored().unwrap(), None);
    assert_eq!(restored.tables().unwrap(), ["large", "small"]);
    for n in 0..20u8 {
        assert_eq!(restored.get("large", &[n]).unwrap(), Some(value.clone()));
        assert_eq!(restored.get("small", &[n]).unwrap(), Some(vec![n]));
    }
    assert_eq!(restored.get("t", b"after").unwrap(), None);
    // The backup is still one, and can be put back again.
    openkeri_store::backup_position(&kept.0).unwrap();
}

/// A backup taken while another thread writes is one state of the store: each commit there
/// writes a pair of keys, and the backup never holds half a pair.
#[test]
fn a_backup_taken_during_writes_is_one_state() {
    let (temp, kept, back) = (Temp::new("busy"), Kept::new("busy"), Temp::new("busy-back"));
    let store = File::open(&temp.0).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = std::thread::spawn({
        let (mut store, stop) = (store.clone(), stop.clone());
        move || {
            let mut n = 0u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) || n < 8 {
                store
                    .apply(&[
                        Change::put("left", n.to_be_bytes().to_vec(), vec![1; 512]),
                        Change::put("right", n.to_be_bytes().to_vec(), vec![2; 512]),
                    ])
                    .unwrap();
                n += 1;
            }
        }
    });
    while store.position().unwrap().commits < 4 {
        std::thread::yield_now();
    }
    let commits = store.backup(&kept.0).unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    assert!(commits >= 4 && commits <= store.position().unwrap().commits);

    let position = openkeri_store::backup_position(&kept.0).unwrap();
    openkeri_store::restore(&kept.0, &back.0, Some(&position), false).unwrap();
    let restored = File::open(&back.0).unwrap();
    let (left, right) = (
        restored.range("left", &[]).unwrap(),
        restored.range("right", &[]).unwrap(),
    );
    assert_eq!(left.len() as u64, commits);
    assert_eq!(right.len() as u64, commits);
}

/// A backup is an earlier state. It is put back over a store that went on only when the caller
/// gives up what came after; the store then keeps a mark, and counts on from after the highest
/// count it was shown, so no count is given twice.
#[test]
fn an_older_backup_is_put_back_only_by_forgetting() {
    let (temp, kept) = (Temp::new("forget"), Kept::new("forget"));
    let mut store = File::open(&temp.0).unwrap();
    put(&mut store, "a", "1");
    store.backup(&kept.0).unwrap();
    put(&mut store, "b", "2");
    put(&mut store, "c", "3");
    let known = store.position().unwrap();
    assert_eq!(known.commits, 3);

    // While a process holds the store, nothing is put back.
    let held = openkeri_store::restore(&kept.0, &temp.0, None, true)
        .unwrap_err()
        .0;
    assert!(held.contains("held by a process"), "{held}");
    drop(store);

    // The backup is at the count it had: before the store and its seal.
    let refused = openkeri_store::restore(&kept.0, &temp.0, None, false)
        .unwrap_err()
        .0;
    assert!(refused.contains("forgets 2 commits"), "{refused}");
    assert_eq!(
        File::open(&temp.0).unwrap().get("t", b"c").unwrap(),
        Some(b"3".to_vec())
    );

    let done = openkeri_store::restore(&kept.0, &temp.0, None, true).unwrap();
    assert!(!done.latest);
    assert_eq!((done.backup, done.commits, done.forgotten), (1, 4, Some(2)));
    // It opens at the position known before, which an older copy does not.
    let mut store = File::open_at(&temp.0, &known).unwrap();
    assert_eq!(store.get("t", b"a").unwrap(), Some(b"1".to_vec()));
    assert_eq!(store.get("t", b"c").unwrap(), None);
    let mark = store.restored().unwrap().unwrap();
    assert_eq!((mark.times, mark.from), (1, 1));
    put(&mut store, "d", "4");
    assert_eq!(store.position().unwrap().commits, 5);

    // A second backup holds the mark, and a second forgetting counts it.
    store.backup(&kept.0).unwrap();
    put(&mut store, "e", "5");
    drop(store);
    let done = openkeri_store::restore(&kept.0, &temp.0, None, true).unwrap();
    assert_eq!((done.backup, done.commits), (5, 7));
    let mark = File::open(&temp.0).unwrap().restored().unwrap().unwrap();
    assert_eq!((mark.times, mark.from), (2, 5));
}

/// A position kept elsewhere shows a backup to be behind where the seal is gone with the disk,
/// and one from another store is refused whatever is asked.
#[test]
fn a_known_position_counts_as_the_seal_does() {
    let (temp, kept, new) = (
        Temp::new("known"),
        Kept::new("known"),
        Temp::new("known-new"),
    );
    let mut store = File::open(&temp.0).unwrap();
    put(&mut store, "a", "1");
    store.backup(&kept.0).unwrap();
    put(&mut store, "b", "2");
    let known = store.position().unwrap();

    let refused = openkeri_store::restore(&kept.0, &new.0, Some(&known), false)
        .unwrap_err()
        .0;
    assert!(refused.contains("forgets 1 commits"), "{refused}");
    let done = openkeri_store::restore(&kept.0, &new.0, Some(&known), true).unwrap();
    assert_eq!((done.commits, done.forgotten), (3, Some(1)));

    // Another store's seal, file and position each refuse it.
    let other = Temp::new("known-other");
    let mut another = File::open(&other.0).unwrap();
    put(&mut another, "x", "y");
    let position = another.position().unwrap();
    drop(another);
    for forget in [false, true] {
        let refused = openkeri_store::restore(&kept.0, &other.0, None, forget)
            .unwrap_err()
            .0;
        assert!(refused.contains("of another store"), "{refused}");
        let refused = openkeri_store::restore(&kept.0, &new.0, Some(&position), forget)
            .unwrap_err()
            .0;
        assert!(refused.contains("of another store"), "{refused}");
    }
    assert_eq!(
        File::open(&other.0).unwrap().get("t", b"x").unwrap(),
        Some(b"y".to_vec())
    );
    // A store is not a backup.
    let refused = openkeri_store::restore(&other.0, &new.0, None, true)
        .unwrap_err()
        .0;
    assert!(refused.contains("is not a backup"), "{refused}");
}

/// Step 11, item 2 (25 December 2026): an older copy of both the store and its seal, put back
/// together, opens by the files alone. A position kept elsewhere refuses it.
#[test]
fn an_older_copy_with_its_seal_is_refused_at_a_known_position() {
    let (first, first_seal, second, second_seal) = two_commits("position");
    let latest = Temp::holding("position-latest", &second, &second_seal);
    let known = File::open(&latest.0).unwrap().position().unwrap();
    assert_eq!(known.commits, 2);
    File::open_at(&latest.0, &known).unwrap();

    let both = Temp::holding("position-both", &first, &first_seal);
    File::open(&both.0).expect("the files alone show nothing");
    let refused = File::open_at(&both.0, &known).unwrap_err().0;
    assert!(refused.contains("rolled back with its seal"), "{refused}");

    // Another store, and no store, are refused too, and none is made.
    let other = Temp::new("position-other");
    drop(File::open(&other.0).unwrap());
    let refused = File::open_at(&other.0, &known).unwrap_err().0;
    assert!(refused.contains("another store"), "{refused}");
    let none = Temp::new("position-none");
    let refused = File::open_at(&none.0, &known).unwrap_err().0;
    assert!(refused.contains("there is no store"), "{refused}");
    assert!(!none.0.exists());
}

/// A backup that was damaged is refused, and the store in place stays.
#[test]
fn a_damaged_backup_is_not_put_back() {
    let (temp, kept) = (Temp::new("damaged-backup"), Kept::new("damaged-backup"));
    let mut store = File::open(&temp.0).unwrap();
    for n in 0..50u8 {
        store
            .apply(&[Change::put("t", vec![n], vec![n; 4096])])
            .unwrap();
    }
    store.backup(&kept.0).unwrap();
    drop(store);
    let mut bytes = std::fs::read(&kept.0).unwrap();
    let middle = bytes.len() / 2;
    for byte in &mut bytes[middle..middle + 4096] {
        *byte ^= 0x55;
    }
    std::fs::write(&kept.0, &bytes).unwrap();
    openkeri_store::restore(&kept.0, &temp.0, None, true).expect_err("a damaged backup");
    assert_eq!(File::open(&temp.0).unwrap().position().unwrap().commits, 50);
    // Cut short, and no file at all.
    std::fs::write(&kept.0, &bytes[..middle]).unwrap();
    openkeri_store::restore(&kept.0, &temp.0, None, true).expect_err("a backup cut short");
    std::fs::remove_file(&kept.0).unwrap();
    let refused = openkeri_store::restore(&kept.0, &temp.0, None, true)
        .unwrap_err()
        .0;
    assert!(refused.contains("there is no backup"), "{refused}");
}

/// A backup is as private as its store.
#[test]
#[cfg(unix)]
fn a_backup_has_the_permissions_of_its_store() {
    use std::os::unix::fs::PermissionsExt;
    let (temp, kept) = (Temp::new("private"), Kept::new("private"));
    let store = File::open(&temp.0).unwrap();
    std::fs::set_permissions(&temp.0, std::fs::Permissions::from_mode(0o600)).unwrap();
    store.backup(&kept.0).unwrap();
    let mode = std::fs::metadata(&kept.0).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// Step 11, items 3 and 4: the store gives the size of its file, and each table with what it
/// holds.
#[test]
fn a_store_lists_its_tables_and_their_sizes() {
    let temp = Temp::new("listing");
    let mut store = File::open(&temp.0).unwrap();
    assert_eq!(store.listing().unwrap(), []);
    let empty = store.bytes().unwrap();
    assert_eq!(empty, std::fs::metadata(&temp.0).unwrap().len());
    store
        .apply(&[
            Change::put("b", b"k1".to_vec(), vec![1; 100]),
            Change::put("b", b"k2".to_vec(), vec![2; 100]),
            Change::put("a", b"key".to_vec(), vec![3; 5000]),
        ])
        .unwrap();
    let listing = store.listing().unwrap();
    let names: Vec<&str> = listing.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!((listing[0].entries, listing[0].stored), (1, 5003));
    assert_eq!((listing[1].entries, listing[1].stored), (2, 204));
    for table in &listing {
        assert!(table.bytes >= table.stored, "{table:?}");
    }
    store
        .apply(&[Change::Delete {
            table: "b".into(),
            key: b"k1".to_vec(),
        }])
        .unwrap();
    assert_eq!(store.listing().unwrap()[1].entries, 1);
    // The file holds every table, and is no smaller for a key removed.
    assert!(store.bytes().unwrap() >= empty);
    assert!(store.bytes().unwrap() >= listing.iter().map(|t| t.bytes).sum::<u64>());
}

/// Writes a key of a store's own record, as another version of the crate would.
fn own(path: &std::path::Path, key: &[u8], value: Option<&[u8]>) {
    let database = redb::Database::open(path).unwrap();
    let write = database.begin_write().unwrap();
    {
        let definition: redb::TableDefinition<&[u8], &[u8]> =
            redb::TableDefinition::new("openkeri-store");
        let mut table = write.open_table(definition).unwrap();
        match value {
            Some(value) => table.insert(key, value).unwrap(),
            None => table.remove(key).unwrap(),
        };
    }
    write.commit().unwrap();
}

/// Step 11, item 5 (25 December 2026): a store has the number of its format. `migrate` is the
/// one step that brings a store up: here from format 0, a store made before stores were
/// sealed, with a copy of it as it was. A store at this version's format is left as it is.
#[test]
fn a_store_is_migrated_by_an_explicit_step() {
    let temp = Temp::new("migrate");
    let copy = temp.0.with_file_name(format!(
        "{}.format-0",
        temp.0.file_name().unwrap().to_str().unwrap()
    ));
    {
        let database = redb::Database::create(&temp.0).unwrap();
        let write = database.begin_write().unwrap();
        {
            let definition: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("t");
            let mut table = write.open_table(definition).unwrap();
            table.insert(b"a".as_slice(), b"old".as_slice()).unwrap();
        }
        write.commit().unwrap();
    }
    File::open(&temp.0).expect_err("of format 0");
    let done = openkeri_store::migrate(&temp.0).unwrap();
    assert_eq!((done.from, done.to), (0, openkeri_store::FORMAT));
    assert_eq!(done.copy.as_deref(), Some(copy.as_path()));
    // The copy is the store as it was: with no own record.
    assert!(File::open(&copy)
        .unwrap_err()
        .0
        .contains("made before stores were sealed"));
    let _ = std::fs::remove_file(&copy);

    let mut file = File::open(&temp.0).unwrap();
    assert_eq!(file.get("t", b"a").unwrap(), Some(b"old".to_vec()));
    put(&mut file, "b", "new");
    let position = file.position().unwrap();

    // While a process holds it, and once it is up to date, nothing is done.
    let held = openkeri_store::migrate(&temp.0).unwrap_err().0;
    assert!(held.contains("held by a process"), "{held}");
    drop(file);
    let seal = std::fs::read(temp.seal()).unwrap();
    let again = openkeri_store::migrate(&temp.0).unwrap();
    assert_eq!((again.from, again.to, again.copy), (done.to, done.to, None));
    assert_eq!(std::fs::read(temp.seal()).unwrap(), seal);
    assert_eq!(File::open(&temp.0).unwrap().position().unwrap(), position);
}

/// A store written by a later version is not opened, not migrated and not put back; a store
/// that its seal does not take is not migrated either.
#[test]
fn a_later_format_and_an_unsealed_store_are_not_migrated() {
    let (temp, kept) = (Temp::new("later"), Kept::new("later"));
    let mut file = File::open(&temp.0).unwrap();
    put(&mut file, "a", "1");
    file.backup(&kept.0).unwrap();
    drop(file);

    let later = (openkeri_store::FORMAT + 1).to_be_bytes();
    own(&temp.0, b"format", Some(&later));
    for refused in [
        File::open(&temp.0).unwrap_err().0,
        openkeri_store::migrate(&temp.0).unwrap_err().0,
    ] {
        assert!(refused.contains("a later version"), "{refused}");
    }
    own(&kept.0, b"format", Some(&later));
    let refused = openkeri_store::restore(&kept.0, &temp.0, None, true)
        .unwrap_err()
        .0;
    assert!(refused.contains("a later version"), "{refused}");

    // At this version's format again, it opens: the format is all that kept it shut.
    own(
        &temp.0,
        b"format",
        Some(&openkeri_store::FORMAT.to_be_bytes()),
    );
    drop(File::open(&temp.0).unwrap());

    let seal = std::fs::read(temp.seal()).unwrap();
    std::fs::remove_file(temp.seal()).unwrap();
    let unsealed = openkeri_store::migrate(&temp.0).unwrap_err().0;
    assert!(unsealed.contains("has no seal"), "{unsealed}");
    std::fs::write(temp.seal(), seal).unwrap();
    let none = Temp::new("later-none");
    assert!(openkeri_store::migrate(&none.0)
        .unwrap_err()
        .0
        .contains("there is no store"));
}
