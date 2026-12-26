# Security policy

openkeri verifies key event logs, credentials and the signatures on them, so a flaw in it can
let a forged or revoked key, event or credential be accepted as genuine. Please report a
suspected vulnerability privately, through GitHub's
[private vulnerability reporting](https://github.com/bizarc/openkeri/security/advisories/new),
not in a public issue.

Include the version or commit, the crate (`openkeri`, `openkeri-store`, `openkeri-net`,
`openkeri-serve`, `openkeri-vlei`, `openkeri-tsp`, `openkeri-webs`, `openkeri-webs-net`, `openkeri-json` or `openkeri-c`), what you sent, what it accepted or refused, and what you expected. A stream or
store file that shows it helps most. We aim to acknowledge a report within three working days.

Only the latest release is supported.

How the crates are fuzzed, and the findings so far, are in [fuzz/README.md](fuzz/README.md).

What the checks of secrets and dependencies found, with the command for each and its limits, is in
[RESULTS.md](RESULTS.md). Each dependency, with its owners and the
recommendation on it, is in [DEPENDENCIES.md](DEPENDENCIES.md). CI refuses one that is not there.
