# KERI registry reference vectors (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-10
- Sources: `src/keri/vdr/eventing.py` (`Tever` and the event builders) and
  `src/keri/vdr/viring.py` (`RegStateRecord`, `VcStateRecord`)

## Generation

keripy is pinned in `tools/reference-vectors/pyproject.toml` and `uv.lock`. From the repository
root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/tever_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/tever_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH` to your libsodium location if pysodium cannot find it.

## How the outcomes were recorded

Each scenario runs keripy's `Kevery` and one `Tever`, unmodified. The issuer's key events go
through keripy's parser; a registry event is given to the `Tever` with its anchoring couple and
the backers' signatures.

Each step records the message, `Accepted` or the error raised, the registry's and each
credential's state, and the SAIDs keripy holds for each. A scenario ends with `further`: events
keripy was not offered.

## Contents

Three scenarios, 62 steps in all:

- `backerless_registry`: a registry without backers and a credential of it, each event before and
  after the issuer anchors it.
- `refused`: events a registry without backers does not take.
- `backed_registry`: a registry with two backers, its inception and rotation with too few and
  enough signatures, and rotations that do not fit.
