# KERI reference vectors of many registries (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-10
- Sources: `src/keri/vdr/eventing.py` (`Tevery`, `Tever` and the event builders) and
  `src/keri/vdr/viring.py` (`Reger`)

## Generation

keripy is pinned in `tools/reference-vectors/pyproject.toml` and `uv.lock`. From the repository
root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/tevery_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/tevery_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH` to your libsodium location if pysodium cannot find it.

## How the outcomes were recorded

Each scenario runs keripy's `Kevery` and `Tevery`, unmodified. Steps are the issuer's key events
(`event`), registry and credential events given to `Tevery.processEvent` (`tel`),
`Tevery.processEscrows` (`escrows`) and unsigned queries given to `Tevery.processQuery` (`query`).

Each step records the message, `Accepted` or the error raised, every registry's and credential's
state, the SAIDs keripy holds for each, and the SAIDs in its three escrows. A scenario ends with
`further`: events keripy was not offered.

## Contents

Four scenarios, 74 steps in all:

- `out_of_order`: two registries of one issuer; credential events offered before their registry
  or their issuance.
- `anchorless`: a registry and a credential offered before the issuer's log holds their anchors.
- `backed_registry`: a registry with two backers; events waiting for signatures and for the event
  before them.
- `queries`: a registry without backers and one with, asked for their events (`tels`) and their
  states (`tsn`).
