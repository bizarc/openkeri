# openkeri-store

A database behind the storage trait of [`openkeri`](https://crates.io/crates/openkeri).
It keeps the state of a KERI party in one file: key event logs, credential
registries, reply records, exchanges and a keeper's records.

`File` is an `openkeri::store::Store`. The core crate's state machines
write each change they accept through it, and each opens again from it.

```rust
use openkeri::kel::Log;
use openkeri::store::Stored;
use openkeri_store::File;

let file = File::open("party.redb")?;
let mut log = Stored::open(file, |store| Log::open(store))?;
let outcome = log.update(|log| log.process(message))??;
```

- **One batch, one transaction.** What one change touches is written whole
  or not at all.
- **Verified on open.** The core crate takes every stored event through
  the checks of an arriving event again. A file that was altered does not
  open.
- **Sealed beside the file.** An older state of the file is a sound file:
  a whole older copy put in its place, or a latest commit damaged after a
  crash, which redb takes for a torn one and opens without. So the file counts its commits, in
  the transaction of each, and after each commit, before the write
  returns, the count is written to a seal beside it: the name with `.seal`
  added. A file with fewer commits than its seal is refused as rolled
  back; one with more met a crash or a power cut between a commit and its
  seal, and the seal is brought up. A seal that is missing, another store's, or not a seal, is refused, and so is a missing file
  whose seal is past its first commit. A store made before seals, by 0.9.0
  or before, is refused until it is sealed once with `File::seal`
  (`openkeri-serve seal`, `openkeri seal`). An older copy of both the file
  and its seal, put back together, opens by the files alone: see "A position
  kept elsewhere" below. The seal is not synced at each commit,
  which would double what a write costs: it holds after a killed process,
  and after a power cut it may be behind by the commits whose seals were
  not on disk yet, and a rollback of those is not seen.
- **Made whole, then moved into place.** A new store is made under the
  name with `.new` added, sealed, and moved to its path once it is whole, so an
  empty file at the path is a store cut to nothing, and is refused rather
  than made again.
- **Checked while it runs.** `File::check` answers whether the open store still
  reads, agrees with its seal, and is still at its path with its seal: what
  a service's health check asks. It does not read the records.
- **Backed up while it is open.** `File::backup` writes the store to
  another file as one commit left it. It reads in one transaction, so
  writes go on meanwhile and are not in the backup. The backup is one file:
  a store with the same identifier and every table, marked as a backup in
  its own record, with the permissions of the store's file. It is not
  opened as a store. `backup_position` gives its identifier and its count
  of commits, and checks every page of it.
- **Put back on purpose.** `restore` puts a backup back as the store, with
  its seal. A backup is an earlier state, so it is put back only where it
  is shown to be the latest: at the count of the seal beside the store, of
  the store where it still opens, and of a position the caller kept, or
  after them. A backup before one of those, or one with nothing to show how
  far the store had come, is put back only with `forget`. The store then
  counts on from one after the highest count shown, so no count is given
  twice, and keeps a mark (`File::restored`). A backup of another store is
  refused, and so is any backup while a process holds the store.
- **A position kept elsewhere.** `File::position` gives the store's
  identifier and its count of commits. `File::open_at` opens a store only
  where it is that store, at that count or after it. A program that keeps
  the position where a copy of the file does not reach, such as another
  host or a database, and opens with it, has an older copy of the file and
  its seal refused. The crate keeps no such record: where it is kept, and
  how often, is for the program that runs the store.
- **A format, and one step to bring a store up.** A store has the number
  of its format in its own record; `FORMAT` is this version's, 1. A store
  of a later format was written by a later version and is refused. One of
  an earlier format is refused until `migrate` is run once, with no process
  on it: an upgrade of the program changes no store by itself. `migrate`
  copies the store as it was, to the name with `.format-` and its format
  added, then makes every step the store lacks in one transaction with the
  new format, so a store is never between two formats. The store's count of
  commits and its seal stay, and a store that its seal does not take is
  not migrated. To go back, before anything is written with the new
  version, move the copy over the store. The steps are a list in the
  crate: a change to what the file holds is a new step at its end. Format
  0 is a store made before seals, and its step gives it its own record and
  its seal, as `File::seal` does.
- **Listed.** `File::bytes` gives the size of the file, and
  `File::listing` each table with its entries, the bytes of its keys and
  values, and the bytes of the pages it takes, all from one transaction.
  A listing reads every page.
- **One process at a time.** A second open of a file fails while the first
  is held. Clones of a `File` share it inside one process, and
  `openkeri::store::Scoped` gives each holder tables of its own.
- **The state sets what is read from it.** A state opened with
  `open` holds everything in memory, and the file is its record. One opened
  with `open_through` reads the file for what it does not hold. The store
  keeps up to 8 MiB of the file's pages in memory.

The file is a [redb](https://docs.rs/redb) database: pure Rust, with no C
library to build.
