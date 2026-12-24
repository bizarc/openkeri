# Results: dependencies and timing of openkeri-store

What was checked in openkeri-store, with the command for each result and what the check does not show. 24
December 2026, with rustc 1.101.0. Most of what handles a secret is in openkeri, and
[its page](../RESULTS.md) has the measurements. These are the checks of the project itself, and not an
independent audit.

## Secrets

**Result: nothing to fix, by reading the code.** The crate stores logs and compares public values. It
handles no seed and no salt. Nothing was measured here.

### Limits

- `redb` was not measured, since it holds no secret for this crate.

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
