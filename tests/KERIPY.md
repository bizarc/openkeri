# Flows against keripy

The `keripy` job in `.github/workflows/ci.yml` runs this crate against keripy
from PyPI, 1.3.6 and the newest release (see "Versions"): keripy's command line
(`kli`), this crate's command line (`openkeri`, from `openkeri-cli`), this
crate's witness (`openkeri-serve`), and the ignored
tests in `openkeri-net/tests/keripy.rs`. Each flow below is run in both
directions:

- **keripy → this crate**: keripy makes it, and this crate takes it and
  verifies it.
- **this crate → keripy**: this crate makes it, and keripy takes it and
  verifies it.

A step fails where the two disagree. Where a direction is not run, the reason is
written down under "Decisions".

The job has two halves. The first uses one keripy witness (`wan`, on port 5642),
which keeps the mailboxes; the second uses this crate's witness (port 5652). The
step names below are the names in the job.

## The flows

| Flow | keripy → this crate | this crate → keripy |
|---|---|---|
| Single-signature log | **Run.** "keripy and this crate's command line make the same log": `openkeri log import` takes the log `kli export` writes, event for event. "A keripy controller uses this crate's witness": the witness takes keripy's inception, rotation and interaction and receipts each. | **Run.** The same step: one salt makes the same identifier and the same three events on both sides. "This crate's command line uses a keripy witness, and keripy takes the logs": keripy resolves the introduction and holds the log. |
| Multi-signature group | **Run.** "Two keripy controllers form a group through this crate's witness": `kli multisig incept` by both members; this crate's witness verifies and receipts the inception, and the command line, resolving the group's introduction, holds it with both keys. | **Run.** "This crate's command line uses a keripy witness, and keripy takes the logs": the command line proposes a group of carol and keripy's kim, `kli multisig join` signs it, then the same for the group's rotation; `kli status` shows each. "keripy takes group rotations that drop a member and bring it back": the command line's group rotates with carol's key alone, committing to her next key only and so dropping kim, then commits to kim's next key again; keripy holds both rotations. |
| Delegation | **Run.** "A keripy delegator approves a delegate through this crate's witness" (inception) and "A keripy delegate rotates through this crate's witness" (rotation): the delegate asks through a proxy, `kli delegate confirm` anchors, this crate's witness holds the event and the delegator's anchor, and the command line holds it with its delegator. For the rotation, a fresh keripy keystore also takes both logs from the witness and holds the rotation (`kli kevers`), and `kli delegate confirm` may end with one known error of its own (see "Decisions"). Also keripy as delegator of the command line's erin, in "This crate's command line uses a keripy witness": the command line takes keripy's anchor. `kli delegate confirm` does not end within the step: after anchoring it waits to hold erin's inception from erin's witness, which serves the copy it receipted before the anchor, without the seal source couple; keripy's delegator keeps that copy in escrow. The step stops confirm once erin holds. | **Run.** "This crate's command line uses a keripy witness" (carol delegates dave's inception) and "keripy takes a delegated rotation this crate's command line makes" (dave's rotation): keripy, resolving both introductions, holds dave's log as anchored. "keripy joins a delegated group this crate's command line proposes": a group of carol and keripy's kim with the command line's frank as delegator; `kli multisig join` signs the inception and ends once frank's anchor holds, and a fresh keripy keystore holds the group with its delegator. |
| Partial rotation | **Run.** "A keripy group rotates with one member's key through this crate's witness": a group of two whose next threshold is one; `kli multisig rotate` with one signing member reveals one of the two next keys, from place 1 to place 0. This crate's witness receipts it and the command line holds it. | **Run.** "keripy takes a group rotation that reveals one of two next keys": the command line's group of kim and carol, next threshold one, rotates with carol's key alone (`group rotate --signing carol`), from place 1 to place 0. keripy's witness receipts it, and keripy holds it. |
| Recovery (a rotation that supersedes interactions) | **Not run: keripy cannot.** See "Decisions". | **Run.** "keripy takes a recovery rotation this crate's command line makes": `openkeri id rotate --recover` rotates over two interactions keripy already holds; `kli import` takes the log again and keripy holds the rotation in their place. |
| Registries with backers | **Partly run.** "This crate verifies a credential keripy issues from a registry that can have backers": a registry without the `NB` trait and with no backers, so its issuance is a `bis`. A registry with a backer: **not run: keripy cannot.** See "Decisions". | **Run.** "keripy takes a credential this crate issues from a registry with a backer": one backer, threshold one, whose signatures go with the registry's inception and the issuance; `kli vc import` takes them and `kli vc list` shows the credential. Also through the command line, in "keripy takes a credential from a registry with a backer this crate's command line makes": this crate's witness is the backer and signs each event once the issuer's log anchors it. |
| Registries with no backers | **Run.** "This crate verifies a credential keripy issues" and "A keripy issuer publishes a registry to this crate's witness". Also "keripy takes a credential this crate's command line issues, and the reverse": `openkeri credential import` takes the stream `kli vc export --full` wrote, and `credential verify` verifies it. | **Run.** "keripy takes a credential this crate issues", and through the command line in "keripy takes a credential this crate's command line issues, and the reverse": `registry new` and `credential issue` with keripy's witness as the issuer's witness, and `kli vc import` takes what `credential export` writes. |
| Private credentials | **Run.** "This crate's command line verifies a private credential keripy issues": `kli vc create --private` writes a nonce at the top and another in the attributes; a store that holds only the schema takes the stream `kli vc export --full` wrote (`credential import`), and `credential verify` verifies it. | **Run.** "keripy takes a private credential this crate's command line issues": `credential issue --private` from a registry with no backers writes one nonce at the top and another in the attributes, as keripy does; `kli vc import` takes the export and `kli vc list` shows the credential. |
| Registries of the ACDC specification (`rip`, `upd`, `bup`) and version 2 credentials | **Not run: keripy cannot.** keripy 1.3.6 has neither. | **Not run: keripy cannot.** The command line's own tests check them: `openkeri-cli/tests/credentials.rs`. |
| Sets issued in bulk (`credential issue --copies`) | **Not run: keripy cannot.** keripy 1.3.6 has no bulk issuance. | **Not run: keripy cannot.** The command line's own tests check them: `openkeri-cli/tests/credentials.rs`. |
| IPEX grant and admit from the command line | **Run.** "keripy admits a credential this crate's command line grants, and the reverse": `kli ipex grant` grants carol a credential through carol's mailbox at keripy's witness; `mailbox read` takes the grant and its parts, `exchange admit` verifies the credential and sends the admit, and `kli ipex list --type admit` shows it. | **Run.** In the same step: `exchange grant` sends keripy's holder carol's log, the registry and the grant; `kli ipex list --type grant` shows it, `kli ipex admit` admits it and holds the credential, and `exchange show` shows the grant answered once `mailbox read` takes the admit. apply, offer, agree and spurn are checked by the command line's own tests (`openkeri-cli/tests/exchange.rs`). |
| IPEX for a group | **Run.** "This crate's command line joins a grant a keripy member proposes for their group": keripy's kim runs `kli ipex grant` for the group of carol and kim; carol reads the proposal, signs it with `exchange join`, and sends the grant, since her key signs first; `kli ipex list --type grant` shows that vic holds it, `kli ipex admit` admits it, and `exchange show` shows it answered. The other steps are not run: keripy 1.3.6's `kli ipex apply` is a stub. The step then clears kim's notices (`kli notifications rem --all`): `kli multisig join` waits only while there is none, so the notice carol's signature leaves would end the next join before its proposal came. | **Run.** In "This crate's command line uses a keripy witness": the command line proposes the group's apply for carol and keripy's kim (`exchange apply team`, as `/multisig/exn`); `kli ipex join` verifies carol's signature and signs; carol, whose key signs first and whom keripy therefore elects, sends the apply once she reads kim's signature; and `kli ipex list --type apply` shows that vic, a keripy identifier outside the group, holds it with both signatures. The group's grant and admit, with `exchange join` on both sides, are checked by the command line's own tests (`openkeri-cli/tests/exchange.rs`). |
| Keys made outside the keeper | **Not run.** keripy's command line makes no exit rotation from a recovery code. | **Run.** In "keripy takes an exit rotation a recovery code signs": an identifier commits to a recovery code's key (`id new --next-digest`), the code signs its exit rotation to a passkey's key (`recovery rotate`, `key derive`), and keripy, importing the log, holds the rotation with the recovery key and the new next digest. In "A keripy wallet takes over an identifier after its exit rotation", a keripy keystore gives the next key, takes the log from this crate's witness, and `kli rotate` signs the rotation after the exit ([`interop/exit/README.md`](../interop/exit/README.md)). In the first step, a salt from `salt new` makes the same identifier in keripy and in the command line. |
| Next keys kept offline (custodial rotation) | **Not run.** keripy 1.3.6's command line makes no rotation that names a new signing key beside a next key at weight 0, outside a group. | **Run.** "keripy takes rotations an offline key signs": two rotations asked for by one store and signed by another (`offline request`, `offline sign`, `offline finish`), each followed by an interaction the new online key signs alone, then a third that supersedes the last interaction (`--recover-from`); `kli import` takes each log and keripy holds the new keys and next digest. |
| Witness codes | **Run.** "A keripy controller uses this crate's witness with codes": `kli witness authenticate` gets the secret and `kli witness submit --authenticate` sends a code with the inception. | **Run in part.** "This crate's command line uses a witness with codes, and keripy takes the log": this crate's witness receipts the command line's events, with codes it makes from the secret it keeps and with codes Python's standard library makes from the `otpauth` URL, and keripy resolves the log. A witness of keripy's: **not run.** See "Decisions". |
| Annotated streams | **Partly run.** In "keripy takes a credential this crate's command line issues, and the reverse": a store holding only the schema runs `stream verify` on keripy's credential stream, and the credential verifies. keripy 1.3.6's `annot` reads only CESR-native frames and refuses a JSON message ("Expecting stream tritet=msg"), so keripy annotating a credential stream for `stream deannotate` is not run. | **Run.** In the same step: `stream annotate` annotates the command line's credential stream, and keripy's `denot` gives back the same bytes. |
| IPEX grant and admit | **Run.** "This crate admits a credential keripy grants": `kli ipex grant` sends the grant to this crate's issuer and writes it to a file; the grant names this crate's issuer in its attributes (`a.i`) and leaves `rp` empty, as keripy 1.3.6 does, and an admit is taken only from the party `a.i` names; this crate takes the grant and each part it embeds (`acdc`, `iss`, `anc`) with that part's attachments, verifies the credential, admits, and sends the admit to the keripy issuer's mailbox; `kli ipex list --type admit` shows it. | **Run.** "keripy admits a credential this crate grants": this crate's issuer grants keripy's holder the credential it issued, each embedded part carrying its attachments as keripy's do; `kli ipex list --type grant` shows the grant, `kli ipex admit` admits it, and this crate takes the admit from its mailbox. |
| `did:webs` files | **Run**, in the job `did-webs-reference` and not in the `keripy` job: keripy 1.2.14 under did-webs-resolver 0.3.7 makes an identifier, a registry with no backers, a designated aliases credential and a rotation, and `openkeri-webs` verifies every message of the `keri.cesr` the reference generates (`openkeri-webs/tests/reference.rs`). | **Run**, in the same job: keripy takes in every message of the `keri.cesr` that `openkeri did webs publish` writes, and the reference reads the designated aliases from its credential (`tools/webs/reference_exchange.py check`). |

Besides the job, `cargo test` holds keripy's published vectors (see the
README's "Tests"): signed logs with weighted thresholds and with delegation
(`tests/keripy_logs.rs`), and registry events with backers byte for byte
(`tests/k9.rs`). Two tests in `openkeri-net/tests/keripy.rs` run with no keripy
and check what the job sends first: a grant made as `kli ipex grant` makes one,
taken and admitted, and a registry with a backer read back from its stream.

## Versions

The job runs against the pinned keripy 1.3.6 and, where it is another version,
the newest release on PyPI (the `keripy-versions` job finds it). CI also runs
weekly, so a new release that disagrees with this crate is seen within a week.
Pre-releases are left out: keripy 2's `.dev` versions are not releases, and
keripy 2.0.0 is taken up within a week of its release. On 21 December 2026 the
newest release is 1.3.6, so the job runs once.

Where the newest release fails a step that 1.3.6 passes, the difference is
either a fault in this crate, fixed here, or a change in keripy. A change in
keripy is written down under "Decisions" with keripy's source lines, and the
step checks each version's own behaviour. Where the comments in the job and
the decisions below name 1.3.6, they say how that version behaves.

## Decisions

**Recovery, keripy → this crate: not run.** keripy 1.3.6's command line has no
way to make a rotation over interactions. `kli rotate` always makes the event
after the last one, and `kli rollback` takes back an interaction only while no
witness has receipted it, which no one else has then seen. keripy's library can
make one, through a script against `keri.core.eventing.rotate`, but that tests
code no keripy user runs from the command line. This crate's own tests hold the
rule (`tests/rules.rs`, `tests/k8.rs` for a witness that takes a superseding
rotation), and keripy's handling of one this crate makes is run.

**Registry with a backer, keripy → this crate: not run.** keripy 1.3.6 makes a
registry with backers (`kli vc registry incept --no-backers "" --backers B`),
but nothing in it signs as a registry's backer: there is no backer service, and
the issuer's registrar sends registry events to its key event log's witnesses
and collects no backer signatures. keripy's issuer takes its own events without
them. This crate counts a backer's signatures toward the registry's threshold
(the README's `tel` row) and holds an event that lacks them, so it would hold
every event of such a registry; that difference is this crate's rule, not a
fault on either side. What is run: keripy's registry of the backer kind with no
backers, and keripy taking this crate's registry with a signing backer.

**Witness codes, this crate → a witness of keripy's: not run.** keripy 1.3.6 has
the client of witness codes and no witness that asks for them. The KERI
Foundation's witness (keri-foundation/witness-hk, at 126aafa) is not on PyPI
and pins an unreleased keripy. It reads the log posted to `/aids` with version 2
attachment groups and frames its receipts with them, and the command line sends
version 1 groups with a version 1 event, as keripy 1.3.6 does.

**`--no-backers` in `kli vc registry incept`.** The option is stored as given
and defaults to true, so any value but an empty string (`--no-backers False`
included) makes a registry with no backers. The job passes an empty string.

**`kli delegate confirm` after a delegated rotation.** In keripy 1.3.6 the
delegator's `kli delegate confirm` (non-group, `src/keri/app/cli/commands/delegate/confirm.py`)
anchors the rotation in an interaction (or rotation), waits for its witnesses'
receipts, and prints "Delegate … rotation Anchored at Seq. No. N". It then
waits with `while eserder.sn < self.hby.kevers[eserder.pre].sn` (line 247),
which is false at once for a rotation the delegator does not yet hold, and calls
`self._processEvent(..., anchorSn=eserder.sn, anchorSaid=eserder.said)` (line
264): the delegate's own sequence number and digest, where the group branch
(line 203) passes the delegator's anchoring event. `Kevery.processEvent` looks
in the delegator's log at the delegate's sequence number, finds no seal there,
and raises "No delegation seal for delegator … of evt 1 drt"
(`src/keri/core/eventing.py` line 2864); `kli` prints it with "ERR:" and exits
with -1 (`src/keri/app/cli/kli.py` line 33). The approval is already anchored,
receipted and published by then, and the delegate completes its rotation.
keripy's own demo (`scripts/demo/basic/delegate.sh`) runs the same commands
without `set -e`, so the exit is never seen there. The step allows exit 255 with
that one message only, and checks the delegation otherwise: the delegator's log
at this crate's witness holds the anchor of the rotation, a fresh keripy
keystore that resolves both logs from the witness holds the rotation, and this
crate's command line holds it with its delegator. The fault is keripy's and is
not in this crate's witness.

## When adding a flow

Run one test per `cargo test` call with `--exact` and its full name: a filter
that matches more than one test runs them all, and tests that write the same
file, or make an identifier the next step makes again, then disagree with what
keripy already holds.

Give each new step `if: ${{ !cancelled() }}`, a `timeout` on every `kli` call
that talks to a witness or waits for another party, and a check that fails the
step when the two sides disagree. In bash run with `-e`, `! command` never
stops the script: check that something is absent with
`if command; then exit 1; fi`.
