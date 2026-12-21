# KERI exchange reference vectors (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-09
- Sources: `src/keri/peer/exchanging.py` (`Exchanger.processEvent`, `processEscrowPartialSigned`,
  `logEvent` and `serializeMessage`), `src/keri/core/parsing.py` (the `exn` branch) and
  `src/keri/db/basing.py` (`resolveVerifiers`)

## Generation

keripy is pinned by commit in `tools/reference-vectors/pyproject.toml` and locked, with hashes, in
`uv.lock` beside it; `uv` installs it and a matching Python. From the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/exchanger_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/exchanger_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH=/opt/homebrew/lib` (or your libsodium location) if pysodium cannot find
libsodium on its own.

## How the outcomes were recorded

Each scenario runs keripy's `Kevery` and `Exchanger`, unmodified, over its own temporary keripy
database, with a handler for `/known` that accepts every message and one for `/refused` that
refuses every message. Messages are fed one at a time through keripy's parser; an `escrows` step
moves keripy's clock and runs `Exchanger.processEscrow`.

Each step records the exact message, the time, the SAIDs keripy then holds as saved (`exns`) and
as waiting (`epse`), the cues it added and the SAIDs its handlers were given. A scenario ends with
`serialized`, what `serializeMessage` writes for each saved message (`null` where keripy raises),
and `responses`, the answer keripy recorded for each prior message.

## Contents

Eight scenarios, 44 steps in all:

- `single_signer`: messages from a sender whose log is held; an answer to one; a route without a
  handler; a message offered twice; a message dated long ago.
- `log_arrives_later`: a message waits for its sender's inception.
- `rotated_signer`: a message signed with the keys of a rotation not held yet, and one signed with
  the keys before a rotation that is held.
- `signatures_arrive_apart`: two signatures offered in two messages.
- `escrow_runs_out`: a message short of signatures at ten and eleven seconds.
- `signatures_that_do_not_count`: another identifier's signature, an event the log does not hold,
  a signature of other bytes, and a non-transferable sender's couples.
- `handler_refuses`: a refused message, offered whole and completed in the escrow.
- `embedded_messages`: a message carrying another with its signatures.
