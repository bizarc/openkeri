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
- **A commit in two phases.** A commit is on disk before the file names
  it the latest, so a latest commit that fails its checks was damaged,
  not torn by a crash, and the file is refused rather than opened at the
  commit before.
- **Sealed beside the file.** An older state of the file is a sound file:
  a whole older copy put in its place, or the header bit naming the latest
  commit flipped back after a crash. So the file counts its commits, in
  the transaction of each, and after each commit, before the write
  returns, the count is written whole and synced to a seal beside it: the
  name with `.seal` added. A file with fewer commits than its seal is
  refused as rolled back; one more is a crash between a commit and its
  seal, and the seal is brought up. A seal two or more behind, missing,
  another store's, or not a seal, is refused, and so is a missing file
  whose seal is past its first commit. A store made before seals, by 0.8.0
  or before, is refused until it is sealed once with `File::seal`
  (`openkeri-serve seal`, `openkeri seal`). What stays out of reach: an
  older copy of both the file and its seal, put back together, opens. That
  takes a record kept off the host.
- **Made whole, then moved into place.** A new store is made under the
  name with `.new` added, sealed, and moved to its path once it is whole, so an
  empty file at the path is a store cut to nothing, and is refused rather
  than made again.
- **One process at a time.** A second open of a file fails while the first
  is held. Clones of a `File` share it inside one process, and
  `openkeri::store::Scoped` gives each holder tables of its own.
- **The state is in memory.** The file is the record; reads come from
  memory. A log larger than memory needs a store that is read through,
  which this is not yet.

The file is a [redb](https://docs.rs/redb) database: pure Rust, with no C
library to build.
