# Results: dependencies and timing of openkeri-cli

What was checked in openkeri-cli, with the command for each result and what the check does not show. 24
December 2026, with rustc 1.101.0. Most of what handles a secret is in openkeri, and
[its page](../RESULTS.md) has the measurements. These are the checks of the project itself, and not an
independent audit.

## Secrets

**Result: one fix.** A secret for witness codes was checked as UTF-8 through a table, at places that the
secret chooses. It now goes through `openkeri::wipe::ascii`. The fix is in release 0.4.1.

One plain comparison on a secret stays: a passcode and its second entry. One person typed both, so there
is no one to learn from the time.

### Limits

- This was found by reading the code after Valgrind found the same thing in openkeri. The command line
  itself was not run under Valgrind, and was not timed.
- `rpassword` was not measured.

## Dependencies beyond advisories

**Result: each dependency has the decision of the maintainer.**  The number includes the crates that come through openkeri. Flagged: `rpassword` with `rtoolbox` (kept).

| Fact | Command |
|---|---|
| 226 crates of other people in a build with every feature, on every platform | `cargo tree -p openkeri-cli -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u \| grep -vc '^openkeri'` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
