# KERI vectors for identifiers the process controls (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-01
- Sources: `src/keri/core/eventing.py` (`Kever.valSigsWigsDel`, `locallyOwned`, `locallyWitnessed`,
  `locallyDelegated`, `escrowMFEvent`, `Kevery.processEvent`, `processReceipt` and `processEscrows`),
  `src/keri/app/habbing.py` (`Habery.makeSignifyHab`, `SignifyHab.make`, `rotate` and `interact`),
  `src/keri/db/basing.py` (`fullyWitnessed`)
- Deterministic inputs: every signing key is 32 bytes of one seed value; the habitat scenario's
  keystore salt is the 16 bytes `0123456789abcdef`; the clock is pinned to `now`.
- Binary fields: every `raw_hex` is the lowercase hexadecimal UTF-8 encoding of the exact message
  bytes; `raw` is the same bytes as text and the two are cross-checked on load. Stored signatures
  are qb64 text, sorted, as keripy's database returns them.

## Why keripy

keripy's `Kevery` treats the prefixes in its database's `prefixes` as its own. An event of such an
identifier, or one that a witness among them receipts, is accepted once fully signed, without
waiting for witnesses or a delegator; the same event arriving from elsewhere is set aside as a
misfit. An agent holds its identifiers' logs this way while witnesses receipt them.
`src/kevery.rs` ports it.

## Generation

keripy is pinned by commit in `tools/reference-vectors/pyproject.toml` and locked, with hashes, in
`uv.lock` beside it; `uv` installs it and a matching Python. From the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/local_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/local_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH=/opt/homebrew/lib` (or your libsodium location) if pysodium cannot find
libsodium on its own.

## How the outcomes were recorded

The generator reuses the scenario runner of `kevery_keripy.py`. Each scenario's `owned` prefixes
are added to keripy's `prefixes` before any message, and a step with `"origin": "local"` is offered
to `processEvent` with `local=True`; the others with `local=False`, as keripy's parser offers what
it receives. `processEscrows` runs after each step. The last scenario instead opens a keripy
`Habery`, whose `Kevery` is strict and local, and registers client-signed events through
`makeSignifyHab` and the habitat's `rotate` and `interact`; its messages replay as local offers.

Each step records the exact message bytes, the exception keripy raised if any, and a snapshot of
what keripy then held, as the other fixtures do, with two additions: `fully_witnessed` for each
accepted event, keripy's `fullyWitnessed` against the witness threshold now in force, and `misfits`,
every event keripy set aside as a misfit.

`rust_outcome` names what the port's `Kevery::process_from` must return. keripy signals a misfit by
raising `MisfitEventSourceError`, which corresponds to the port's misfit outcome.

## Where the port differs

- keripy never removes a misfit, even after the same event is accepted from a local offer. The
  port drops it then, so the comparison sets aside recorded misfits whose event is accepted.
- keripy keeps one set of signatures per event whether escrowed or accepted, and stores a misfit's
  witness signatures unverified. The port carries a misfit's signatures over to the accepted event
  only where they verify. The recorded ones all do.
- Offering an accepted delegated rotation again makes keripy log it a second time. No scenario
  does that.

## Contents

`scenarios` records eight scenarios, 28 messages in all:

- `an_owned_log_runs_ahead_of_its_witnesses`: an inception, a rotation changing a witness and an
  interaction are accepted with no witness signature; receipts then make each fully witnessed.
- `an_owned_event_from_elsewhere_is_a_misfit`: an owned inception from elsewhere is set aside and
  never released; offered locally it is accepted, a later copy only adds a witness signature, and
  the next event from elsewhere is set aside in turn.
- `anothers_event_offered_locally_still_waits`: a local offer of an identifier that is not owned
  waits for its witnesses like any other.
- `an_event_witnessed_here`: with one of its witnesses owned, an inception from elsewhere is a
  misfit, and offered locally it is accepted without the other witnesses.
- `an_owned_delegate_does_not_wait_for_its_delegator`: a delegated inception and rotation are
  accepted with their delegator unknown, and no delegating event is stored.
- `a_delegate_of_an_owned_delegator_from_elsewhere_is_a_misfit`.
- `an_owned_event_still_waits_for_its_signatures`: a two-of-two inception gathers its signatures
  across two local offers and is then accepted unwitnessed.
- `a_habitat_registers_client_signed_events`: a `SignifyHab` made from a client-signed inception
  registers an interaction and a rotation; witness receipts for the inception follow.

Rust tests consume the checked-in fixture and require neither Python nor network access.
