# Results: the rules, a chain by GLEIF's tooling, and dependencies of openkeri-vlei

What was checked in openkeri-vlei, with the command for each result and what the check does not show. 24
December 2026. These are the checks of the project itself, and not an independent audit.

## Each rule

**Result: each of the 32 rules refuses a chain that breaks it, and no other rule fails with it.** `rules` has
such a test for each of the six types, and `schema` for an attribute and for a date.

| What | Command |
|---|---|
| 40 tests over a chain made in memory, with groups of keys and five witnesses for each issuer | `cargo test -p openkeri-vlei --test rules` |
| The list of rules and tests | [`tests/RULES.md`](../tests/RULES.md#the-rules-of-a-vlei) |

## Generated inputs

**Result: no changed credential was valid, and none stopped the program.** One value of a credential was
replaced or removed, and its digests were made again. Each refusal named a rule.

| What | Command |
|---|---|
| 512 cases for each of four properties: changed credentials, and the form of an LEI | `cargo test -p openkeri-vlei --test properties` |

### Limits

- The changes are one at a time, to credentials of one chain. The logs and the registries are not changed
  here: openkeri has its own tests and fuzz targets for them.

## A chain by GLEIF's own tooling

The `vlei` job of CI makes a chain with GLEIF's keripy and GLEIF's workflow script, after it corrects the
digest in the script's rules files. [`interop/vlei/README.md`](../interop/vlei/README.md) says how.

| What the job checks | Command |
|---|---|
| With the rules on keys reported, each of the six credentials is a valid vLEI | `VLEI_CHAIN=... cargo test -p openkeri-vlei --test vlei_chain -- --ignored` |
| With them enforced, each is refused for `gleif-witnesses`, `qvi-keys`, `qvi-witnesses` and `qvi-delegates`, and nothing else: the script makes test identifiers with two members and one witness | the same |
| It is refused under another root, with a link withheld, and with the legal entity's or the QVI's credential revoked, each for that alone | the same |
| Each credential is refused with the digest that GLEIF's scripts state | the same |
| The first two, another GEDA and the revocation of the legal entity's credential, from the command line | `interop/vlei/check-chain.sh` |

### Limits

- **A chain issued with GLEIF's scripts as they are is refused.** The job corrects the rules files first.
  The scripts state one digest for every type, and it is the digest of none of the texts. The README says
  [what a production vLEI must have](README.md#what-a-production-vlei-must-have).
- **These results do not say that credentials in use today verify.** openkeri applies the specifications
  strictly, to credentials issued in production as to any other, and refuses what does not conform.
- The chain in the job has no engagement role that a legal entity issues itself. Only the tests in memory do.
- The job does not compare the answers with those of GLEIF's verifiers.

## Dependencies beyond advisories

**Result: the crate adds no dependency.** It uses openkeri and `serde_json`, which openkeri uses too.

| Fact | Command |
|---|---|
| 100 crates of other people in a build with every feature, on every platform | `cargo tree -p openkeri-vlei -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the last two on each change.
