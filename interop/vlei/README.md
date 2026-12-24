# A vLEI credential chain, made by GLEIF's tooling and verified by this crate

The `vlei` job in `.github/workflows/ci.yml` makes a vLEI chain afresh on each
run, verifies every link with this crate, then revokes a link and checks that
the chain is refused. The job runs on each pull request and weekly.

## The chain

```text
GLEIF root                      two keys, both needed
  | delegates
GLEIF External Delegated AID    two keys, both needed (the GEDA)
  | delegates                   issues: QVI credential
Qualified vLEI issuer           two keys, both needed; rotated once (the QVI)
                                issues: LE, OOR and ECR credentials
Legal entity                    two keys, both needed (the LE)
                                issues: OOR and ECR authorizations
Person                          one key
```

| Link | Issued by | To | Its edge names |
|---|---|---|---|
| `qvi`: qualified vLEI issuer | GEDA | QVI | none |
| `le`: legal entity | QVI | LE | `qvi` |
| `oor_auth`: authorization of an official role | LE | QVI | `le` |
| `oor`: official organizational role | QVI | person | `oor_auth` (`I2I`) |
| `ecr_auth`: authorization of an engagement role | LE | QVI | `le` |
| `ecr`: engagement context role, private | QVI | person | `ecr_auth` (`I2I`) |

The schemas are the six published ones, from `schema/acdc` of
[WebOfTrust/vLEI](https://github.com/WebOfTrust/vLEI).

## What makes it

| Part | Version |
|---|---|
| GLEIF's keripy, `gleif-keri` on PyPI (`kli`, and its six demonstration witnesses) | 1.2.19 |
| GLEIF's schema server, `vlei` on PyPI (`vLEI-server`) | 1.0.7 |
| GLEIF's workflow script, [GLEIF-IT/qvi-software](https://github.com/GLEIF-IT/qvi-software), `qvi-workflow/kli_only/vlei-workflow.sh` | commit `d8ca6822fc9e79cb4b88011dd104c2310eb117e4` |
| The published schemas, WebOfTrust/vLEI | commit `6e1a33ddbf1537d1c7e12dc0dae409c2a58ffafa` |

`make-chain.sh` reads GLEIF's script whole except for its last line, which
starts it, and calls GLEIF's functions in the order of GLEIF's `main_flow`.
It differs from GLEIF's own run in five places:

- **A root is added.** GLEIF's script starts at the GEDA. Here a root is made
  above it by the same functions, with the root's members in the place the
  GEDA's have in GLEIF's script, so the GEDA is a delegated identifier, as it
  is in the vLEI.
- **The rules sections have their own digests.** The rules files of GLEIF's
  script all hold the digest `EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU`,
  over three different texts, and it is the digest of none of them. The ACDC
  specification makes a rules section's `d` the digest of the section. keripy
  does not check it; this crate does, and refuses a credential made from the
  files as they are. `kli saidify` gives each file its digest first.
- **No Sally.** GLEIF's script presents the credentials to GLEIF's verifier,
  Sally. Here this crate is the verifier.
- **The ECR before the OOR.** GLEIF's checks for a grant already made count the
  grants before it and expect this order. Its `main_flow` runs the OOR first,
  and the grant of the ECR is then skipped.
- **Two revocations.** GLEIF's function revokes the QVI credential. The same
  function, given the QVI's names, revokes the legal entity's.

The keys of the root's members are new on each run. The other members have the
demonstration salts that GLEIF publishes in its script. The registries and the
dates, and so the credentials, are new on each run.

## What is checked

`tests/vlei_chain.rs` starts from the published schemas alone and takes in the
streams `kli export` and `kli vc export --full` wrote:

- each link verifies: its schema, its issuer and recipient, its edge, its
  issuer's log and registry, and every link above it;
- the QVI is delegated by the GEDA, and the GEDA by the root. Without the
  root's log, nothing verifies;
- each link is refused with the published rules digest put back;
- with the legal entity's credential withheld, each link below it is refused;
- with the legal entity's credential revoked, the QVI credential verifies, and
  the legal entity's and the four below it are refused, for the revocation
  alone;
- with the QVI credential revoked, all six are refused, for the revocation
  alone.

`check-chain.sh` checks the whole chain and the two revocations again, through
the command line (`openkeri`).

`openkeri-vlei/tests/vlei_chain.rs` holds the same chain to the rules of the
vLEI (`openkeri-vlei`):

- each link is a valid vLEI under the root and the GEDA, with the rules on how
  issuers keep their keys reported. The identifiers here have two members and
  one witness, so four of those rules do not hold, and the test names them;
- with those rules enforced, each link is refused for them and nothing else;
- under another root or GEDA, with a link revoked or withheld, or with the
  digest of GLEIF's rules files, each is refused for that.

`check-chain.sh` asks `openkeri vlei verify` the same, except for the link
withheld and the digest.

## Decisions

**A revocation reaches the verifier from the issuer.** The person's copy of
the chain says nothing of a later revocation. The job hands the verifier the
issuer's own export after it. A verifier that holds only the person's copy
finds the chain valid, as the last registry event it holds says.

**A rules section with another digest is refused, and stays so.** A digest
that is not the digest of its block breaks the ACDC specification, and this
crate makes no exception. The consequence is wide. GLEIF's own scripts for
issuing credentials ([GLEIF-IT/gar](https://github.com/GLEIF-IT/gar), read on
24 December 2026) copy the same rules files in without correcting them, and a
vLEI chain always holds a QVI credential. A chain issued that way is refused
here, though keripy accepts it, until it is issued again with the right digest.
The refusal says that the credential's own digest holds, so it is not taken
for a credential that was changed on its way. This job shows that a chain that
follows the specification verifies. It does not show that the credentials in
use today do. The mismatch is an open report against keripy,
[WebOfTrust/keripy#519](https://github.com/WebOfTrust/keripy/issues/519).

**The versions are pinned together.** `vlei` names the one `gleif-keri` it
runs with, and the workflow script is not released in versions.

**Not part of this job.** The real GLEIF root, and a chain a qualified vLEI
issuer issued in production: this chain has the structure and the schemas of the
vLEI and test keys. openkeri applies the specifications to those as strictly as
it does here.

## Running it

`kli`, `vLEI-server`, `jq` and libsodium are needed, and the ports 5632 to
5637, 5642 to 5647 and 7723 free. keripy keeps its keystores in
`/usr/local/var/keri` where it may write there, and otherwise in `~/.keri`; a
second run needs the first run's keystores removed.

```sh
interop/vlei/make-chain.sh path/to/qvi-software path/to/vLEI target/vlei-chain
VLEI_CHAIN="$PWD/target/vlei-chain" cargo test --test vlei_chain -- --ignored
VLEI_CHAIN="$PWD/target/vlei-chain" cargo test -p openkeri-vlei --test vlei_chain -- --ignored
cargo build -p openkeri-cli
interop/vlei/check-chain.sh target/debug/openkeri target/vlei-chain
```
