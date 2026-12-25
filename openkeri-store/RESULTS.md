# Results: backup, dependencies and timing of openkeri-store

What was checked in openkeri-store, with the command for each result and what the check does not show. 24
December 2026, with rustc 1.101.0. Most of what handles a secret is in openkeri, and
[its page](../RESULTS.md) has the measurements. These are the checks of the project itself, and not an
independent audit.

## Secrets

**Result: nothing to fix, by reading the code.** The crate stores logs and compares public values. It
handles no seed and no salt. Nothing was measured here.

### Limits

- `redb` was not measured, since it holds no secret for this crate.

## What a backup costs

**Result: a backup of an open store took 2 to 41 seconds for files of 79 MB to 1.09 GB, held up to 59 MiB
of memory at any size, and held no write. A writer at full speed doubled the store's file meanwhile.**
25 December 2026, on a Mac with Apple silicon and APFS, in a release build with redb 5.0.1. Records of
700 bytes under keys of 44, in three tables, 16 to a commit. redb keeps free pages, so a file is larger
than the data in it.

| Store file | Data in it | Writer meanwhile | Backup took | Slowest write | File after |
|---|---|---|---|---|---|
| 79 MB | 71 MB | none | 2.2 s | | 79 MB |
| 158 MB | 71 MB | none | 1.7 s | | 158 MB |
| 158 MB | 71 MB | 12 writes a second | 3.4 s | 79 ms | 158 MB |
| 79 MB | 71 MB | 40 writes a second, its full speed | 52 s | 484 ms | 158 MB |
| 570 MB | 293 MB | none | 9.5 s | | 570 MB |
| 570 MB | 293 MB | 43 writes a second, its full speed | 228 s | 2.0 s | 1,141 MB |
| 1,086 MB | 301 MB | none | 35 to 41 s | | 1,086 MB |
| 1,086 MB | 301 MB | 13 writes a second | 76 s | 128 ms | 1,086 MB |

- **Memory:** 59 MiB at most for the 158 MB file and 51 MiB for the 1,086 MB one, as the most the process
  held (`ru_maxrss`). Opening the same stores took 16 to 40 MiB.
- **Growth:** a backup reads in one transaction, and the store keeps the pages of that state until it
  ends. Each write made meanwhile took about 40 to 60 KB of new pages (2,037 writes for 79 MB, 9,703 for
  571 MB). Free pages are used first, so the two runs on files that had them did not grow. The file does
  not shrink after.
- **A write with no backup** took about 30 ms on this machine, which syncs with `F_FULLFSYNC`.

| Fact | Command |
|---|---|
| A store of about N MB of records | `cargo run --release -p openkeri-store --example backup_cost -- fill s.redb N` |
| A backup, with no writer and with one | `... -- backup s.redb s.backup` and `... -- backup s.redb s.backup busy` |
| What a backup holds, and what is put back | `cargo test -p openkeri-store --test file backup` |

### Limits

- Measured on one machine, once or twice for each row. The 35 to 41 seconds at 1,086 MB came after the file
  had left the system's memory; the 9.5 seconds at 570 MB came right after it was written.
- Not measured: Linux, a store over 1.1 GB, and the records of a service in use.
- The other way to copy an open store, with writes held while the file is copied and the copy checked
  after, was measured once to choose between them: writes were held for 1 ms, because APFS copies a
  file without copying its bytes, and a copy of each byte of the 1,086 MB file took 8.1 s. That copy is
  as large as the file, and checking it took 42 to 62 s. It was not built.
- The writer in the example stops 50 ms after each write; the two rows at full speed were measured
  before it did.

## Dependencies beyond advisories

**Result: each dependency has the decision of the maintainer.**  The number includes the crates that come through openkeri. Flagged: `redb` (kept).

| Fact | Command |
|---|---|
| 43 crates of other people in a build with every feature, on every platform | `cargo tree -p openkeri-store -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
