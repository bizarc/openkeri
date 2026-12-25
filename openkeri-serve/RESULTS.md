# Results: load, dependencies and timing of openkeri-serve

What was checked in openkeri-serve, with the command for each result and what the check does not show. 24
December 2026, with rustc 1.101.0. Most of what handles a secret is in openkeri, and
[its page](../RESULTS.md) has the measurements. These are the checks of the project itself, and not an
independent audit.

## Secrets

**Result: nothing to fix, by reading the code.** `Codes::check` in openkeri checks a witness code, and the
page of openkeri has its paths and its times. Whether an identifier has a secret is not hidden, since the
service answers that openly.

### Limits

- The time of an answer over a network was not measured.

## Load for 80 minutes

**Result: passed in 0.13.2, with a small cache of logs. Earlier versions failed, on memory.** Four runs on
25 December 2026 each put 20 operations a second on a witness, a registrar, a watcher and an observer for 80
minutes. In all four, no operation failed, none was dropped and no service restarted. Runs 1 to 3 had the
code of 0.13.1, and the memory of the observer grew more than the limit each time. Run 4 had the fix that is
in 0.13.2, and passed every check.

| | Run 1 | Run 2 | Run 3 | Run 4, with the fix |
|---|---|---|---|---|
| Logs each service keeps in memory | 10,000 (the default) | 500 | 500 | 500 |
| Operations done | 102,452 | 102,300 | 102,300 | 102,300 |
| Errors, drops and restarts | 0 | 0 | 0 | 0 |
| Median time | 3.3 ms | 3.2 ms | 2.7 ms | 2.3 ms |
| 99th percentile | 9.9 ms | 299 ms | 8.1 ms | 4.8 ms |
| Slowest | 84 ms | 1,631 ms | 95 ms | 256 ms |
| Followers had every event after | 14.5 s | 12.5 s | 14.7 s | 9.6 s |
| Growth of the store | passed | passed | passed | passed |
| Memory growth, witness | 13.7 MiB | 5.0 MiB | 3.6 MiB | 6.2 MiB |
| Memory growth, watcher | **21.7 MiB, failed** | 9.2 MiB | 6.6 MiB | 8.7 MiB |
| Memory growth, registrar | 15.9 MiB | **46.5 MiB, failed** | 15.7 MiB | 5.6 MiB |
| Memory growth, observer | **19.9 MiB, failed** | **29.5 MiB, failed** | **23.1 MiB, failed** | 4.6 MiB |
| Registry lookups, 99th percentile after 5 and 75 minutes | not compared | not compared | 3.1 and 14.0 ms | 2.7 and 2.7 ms |

Memory growth is the slope over the last 60 minutes, and the limit is 16 MiB.
[The guide of the tool](../tools/stress/README.md) defines each check. The runs are
[run 1](https://github.com/bizarc/openkeri/actions/runs/51726086461),
[run 2](https://github.com/bizarc/openkeri/actions/runs/51736621013),
[run 3](https://github.com/bizarc/openkeri/actions/runs/51747706225) and
[run 4](https://github.com/bizarc/openkeri/actions/runs/51783150961). The command of runs 3 and 4 is:

```sh
openkeri-stress run --soak --rate 20 --duration 80m --interval 60s --setting cache=500 --out stress-report
```

- **Slow lookups.** To answer for one credential, a registrar read every credential of its registry, so each
  lookup took longer as the registry grew. It now reads the records of that credential alone, and a test
  holds it to that.
- **Memory of the registrar and the observer.** Every ten minutes the observer fetched each registry whole,
  in one answer, and in run 3 the memory of both rose at those minutes. It now fetches a registry in parts of
  250 events. In run 4 the observer rose by less than 1 MiB at those minutes, and the
  registrar by less than 2 MiB.
- **Memory of the witness and the watcher.** In run 1 the cache of logs was still filling. With the small
  cache both passed, before the fix and after it.

### Limits

- **The default cache of 10,000 logs was not run again with the fix.** Run 1 had it, and its watcher failed.
  The fix does not change the cache, so a watcher with the default can still grow as it did there until the cache is full.
- In run 4 the memory of the witness and the watcher rose by a few MiB in the last ten minutes. The cause was
  not looked for.
- The two changes were in one run, so the share of each in the result is not known.
- Run 2 had a slow machine: its times were high from the first minutes, at every service. Its numbers for
  time and memory are weaker evidence than those of the others.
- 80 minutes does not show what memory does over days.
- Each run had one witness, four issuers and one hosted Linux machine that also made the load.

## Dependencies beyond advisories

**Result: each dependency has the decision of the maintainer.**  The number includes the crates that come through openkeri. Its own dependencies are `serde_json`, `tokio` and `zeroize`, and none is flagged.

| Fact | Command |
|---|---|
| 201 crates of other people in a build with every feature, on every platform | `cargo tree -p openkeri-serve -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
