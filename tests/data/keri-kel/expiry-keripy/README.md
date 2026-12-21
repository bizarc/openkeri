# KERI vectors for how long escrows keep what waits (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-01
- Sources: `src/keri/core/eventing.py` (`Kevery.TimeoutOOE`, `TimeoutPSE`, `TimeoutPWE`,
  `TimeoutLDE`, `TimeoutUWE`, `TimeoutURE`, `TimeoutVRE`, `TimeoutQNF` and the escrow processors
  that apply them)
- Deterministic inputs: every signing key is 32 bytes of one seed value; the clock starts at `now`
  and moves only in the steps that say so.
- Binary fields: every `raw_hex` is the lowercase hexadecimal UTF-8 encoding of the exact message
  bytes; `raw` is the same bytes as text and the two are cross-checked on load.

## Why keripy

Each of keripy's escrow processors drops an entry older than that escrow's lifetime when it next
visits it: twenty minutes for out-of-order events and events waiting for a local delegator's
approval, five minutes for queries, an hour for the rest, and never for misfits.
`Kevery::expire_escrows_after` with `EscrowLifetimes::keripy` ports it.

## Generation

keripy is pinned by commit in `tools/reference-vectors/pyproject.toml` and locked, with hashes, in
`uv.lock` beside it; `uv` installs it and a matching Python. From the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/expiry_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/expiry_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH=/opt/homebrew/lib` (or your libsodium location) if pysodium cannot find
libsodium on its own.

## How the outcomes were recorded

The generator reuses the scenario runner of `delegables_keripy.py`. Each scenario puts one thing in
one escrow, then moves keripy's clock to the end of that escrow's lifetime, where the entry is
still held, and one second further, where it is gone. A step with `advance_seconds` moves the clock
to `now`; after every step `processEscrows` and `processEscrowDelegables` run. Each step records a
snapshot of what keripy then held, as the other fixtures do.

`lifetimes_seconds` records keripy's constants; the port's defaults are checked against them.

## Where the port differs

- keripy drops an entry when a processor visits it; the port drops entries when asked to, before
  processing. The replay asks after every clock step.
- A reply waiting for its signer is kept an hour by keripy's `Revery.TimeoutRPE`. The port uses
  the same hour; no scenario records it.

## Contents

`scenarios` records ten scenarios, 34 steps in all: `out_of_order`, `partially_signed`,
`partially_witnessed`, `partially_delegated`, `likely_duplicitous`, `witness_receipt`,
`receipt_couple`, `validator_receipt` and `query`, each held to the end of its lifetime and dropped
a second later, and `misfit`, still held a year later.

Rust tests consume the checked-in fixture and require neither Python nor network access.
