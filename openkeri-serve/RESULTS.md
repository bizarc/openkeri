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

**Result: failed, on memory.** Three runs on 25 December 2026 each put 20 operations a second on a
witness, a registrar, a watcher and an observer for 80 minutes. No operation failed, none was dropped and
no service restarted. The memory of the observer grew more than the limit in all three runs. The cause is
not known, and it is not fixed.

| | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Logs each service keeps in memory | 10,000 (the default) | 500 | 500 |
| Operations done | 102,452 | 102,300 | 102,300 |
| Errors, drops and restarts | 0 | 0 | 0 |
| Median time | 3.3 ms | 3.2 ms | 2.7 ms |
| 99th percentile | 9.9 ms | 299 ms | 8.1 ms |
| Slowest | 84 ms | 1,631 ms | 95 ms |
| Followers had every event after | 14.5 s | 12.5 s | 14.7 s |
| Growth of the store | passed | passed | passed |
| Memory growth, witness | 13.7 MiB | 5.0 MiB | 3.6 MiB |
| Memory growth, watcher | **21.7 MiB, failed** | 9.2 MiB | 6.6 MiB |
| Memory growth, registrar | 15.9 MiB | **46.5 MiB, failed** | 15.7 MiB |
| Memory growth, observer | **19.9 MiB, failed** | **29.5 MiB, failed** | **23.1 MiB, failed** |

Memory growth is the slope over the last 60 minutes, and the limit is 16 MiB.
[The guide of the tool](../tools/stress/README.md) defines each check. The runs are
[run 1](https://github.com/bizarc/openkeri/actions/runs/51726086461),
[run 2](https://github.com/bizarc/openkeri/actions/runs/51736621013) and
[run 3](https://github.com/bizarc/openkeri/actions/runs/51747706225). The command of run 3 is:

```sh
openkeri-stress run --soak --rate 20 --duration 80m --interval 60s --setting cache=500 --out stress-report
```

- **Witness and watcher:** with the small cache, both grew less than half as much and passed. That agrees
  with a cache that was still filling in run 1.
- **Registrar and observer:** the small cache did not stop the growth. The registrar passed run 3 by
  0.3 MiB, so that pass is not evidence that its memory is steady.
- **Registry lookups became slower during each run.** In run 3 the 99th percentile at the registrar was
  3 ms after 5 minutes and 14 ms after 75 minutes. Whether this and the memory have one cause was not
  checked.

### Limits

- Run 2 had a slow machine: its times were high from the first minutes, at every service. Its numbers for
  time and memory are weaker evidence than those of runs 1 and 3.
- 80 minutes does not show whether the memory of the registrar and the observer stops growing later.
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
