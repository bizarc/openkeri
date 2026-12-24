# Results: dependencies and timing of openkeri-serve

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
