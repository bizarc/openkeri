# Results: dependencies and timing of openkeri-net

What was checked in openkeri-net, with the command for each result and what the check does not show. 24
December 2026, with rustc 1.101.0. Most of what handles a secret is in openkeri, and
[its page](../RESULTS.md) has the measurements. These are the checks of the project itself, and not an
independent audit.

## Secrets

**Result: nothing to fix, by reading the code.** The crate carries a secret for witness codes in the body
of a request, and does not compare it. Nothing was measured here.

### Limits

- The TLS library was not measured, and its source was not read.
- A time over a network was not measured.

## Dependencies beyond advisories

**Result: each dependency has the decision of the maintainer.**  The number includes the crates that come through openkeri. Flagged: `aws-lc-rs` with `aws-lc-sys` (kept). `ring` is in the lock file, and nothing builds it.

| Fact | Command |
|---|---|
| 103 crates of other people in a build with every feature, on every platform | `cargo tree -p openkeri-net -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
