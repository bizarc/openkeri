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
  (`openkeri-serve seal`, `openkeri seal`). What stays out of reach: an
  older copy of both the file and its seal, put back together, opens. That
  takes a record kept off the host. The seal is not synced at each commit,
  which would double what a write costs: it holds after a killed process,
  and after a power cut it may be behind by the commits whose seals were
  not on disk yet, and a rollback of those is not seen.
- **Made whole, then moved into place.** A new store is made under the
  name with `.new` added, sealed, and moved to its path once it is whole, so an
  empty file at the path is a store cut to nothing, and is refused rather
  than made again.
- **Checked while it runs.** `File::check` says whether the open store still
  reads, agrees with its seal, and is still at its path with its seal: what
  a service's health check asks. It does not read the records.
- **One process at a time.** A second open of a file fails while the first
  is held. Clones of a `File` share it inside one process, and
  `openkeri::store::Scoped` gives each holder tables of its own.
- **What is read from it is the state's to say.** A state opened with
  `open` holds everything in memory, and the file is its record. One opened
  with `open_through` reads the file for what it does not hold. The store
  keeps up to 8 MiB of the file's pages in memory.

The file is a [redb](https://docs.rs/redb) database: pure Rust, with no C
library to build.
