# KERI vectors for delegations a local delegator approves (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-01
- Sources: `src/keri/core/eventing.py` (`Kever.valSigsWigsDel`, `escrowDelegableEvent`,
  `validateDelegation`, `Kevery.processEscrowDelegables` and `processEscrows`),
  `src/keri/db/basing.py` (`delegables`, `setAes`)
- Deterministic inputs: every signing key is 32 bytes of one seed value; the clock starts at `now`
  and moves only in the steps that say so.
- Binary fields: every `raw_hex` is the lowercase hexadecimal UTF-8 encoding of the exact message
  bytes; `raw` is the same bytes as text and the two are cross-checked on load. Stored signatures
  are qb64 text, sorted, as keripy's database returns them.

## Why keripy

When the process controls a delegator, keripy does not accept a delegated event offered locally on
finding a seal of it in the delegator's log. The event waits in the delegables escrow until the
delegator approves it by recording, for that event, the sequence number and SAID of its own event
that anchors it; `processEscrowDelegables` then offers the event again naming that event. An agent
approves the delegations its identifiers grant this way. `src/kevery.rs` ports it.

## Generation

keripy is pinned by commit in `tools/reference-vectors/pyproject.toml` and locked, with hashes, in
`uv.lock` beside it; `uv` installs it and a matching Python. From the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/delegables_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/delegables_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH=/opt/homebrew/lib` (or your libsodium location) if pysodium cannot find
libsodium on its own.

## How the outcomes were recorded

The generator reuses the scenario runner of `kevery_keripy.py`. Each scenario's `owned` prefixes
are added to keripy's `prefixes` before any message, and a step with `"origin": "local"` is offered
to `processEvent` with `local=True`. After every step `processEscrows` runs, then
`processEscrowDelegables`, as an agent runs them every turn.

Two kinds of step carry no message. A step with `approve` records its `source`, a delegating
event's sequence number and SAID, for the named delegated event with `db.setAes`, as keripy's
delegators do. A step with `advance_seconds` moves keripy's clock forward to `now`.

Each step records a snapshot of what keripy then held, as the other fixtures do, with one
addition: `delegables`, the events waiting for approval. `escrowed_events` does not count them.

`rust_outcome` names what the port's `Kevery::process_from` must return. keripy signals a wait for
approval by raising `MissingDelegableApprovalError`.

## Where the port differs

- keripy records an approval whether or not it holds the event. The port keeps an approval with a
  held event only, so one recorded for an event it does not hold is lost. Only the last step of
  `unapproved_delegation_expires` does that, and nothing follows it.
- For an event already accepted, keripy stores whatever couple is recorded. The port stores it only
  when the delegator's log holds that event and it anchors the delegated one.
- An approval naming an event that does not anchor the delegated one makes keripy move the event
  between its partially delegated and delegables escrows on every pass. The port does the same and
  both come to rest in the partially delegated escrow.

## Contents

`scenarios` records seven scenarios, 35 steps in all:

- `approved_delegation`: a delegated inception and rotation each wait, keep waiting once the
  delegator anchors them, and are accepted when it records the anchoring event.
- `approval_naming_the_wrong_event`: an approval naming an event with no seal leaves the delegate
  partially delegated, even after the delegator anchors it, until an approval names the anchoring
  event.
- `approval_before_the_anchoring_event`: an approval ahead of the delegator's log leaves the
  delegate partially delegated until the named event is accepted.
- `delegating_event_named_by_the_offer`: an offer naming its delegating event needs no approval.
- `witnessed_delegate`: a witnessed delegated inception waits for its witnesses first.
- `delegate_records_its_approval`: the process controlling the delegate records the anchoring event
  for an inception it accepted without one.
- `unapproved_delegation_expires`: an event waiting for approval is held for twenty minutes.

Rust tests consume the checked-in fixture and require neither Python nor network access.
