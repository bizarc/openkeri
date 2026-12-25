# openkeri-vlei

Whether a credential is a valid vLEI: of which type, for which legal entity,
under which root, and why or why not.

[`openkeri`](https://crates.io/crates/openkeri) verifies a chain of
credentials: signatures, digests, delegation, registries, schemas and edges.
It does not know what a vLEI is. This crate adds the rules of GLEIF's vLEI
Ecosystem Governance Framework, version 4.0 of 25 March 2026 (the EGF), and
the policy of whoever relies on the credential.

**A chain issued with GLEIF's current scripts is refused.** The rules files of
those scripts state a digest that is the digest of no published text. See
[What a production vLEI must have](#what-a-production-vlei-must-have).

## Use

```rust
use openkeri::acdc::Credential;
use openkeri::verify::Held;
use openkeri_vlei::{judge, Kind, Policy, Root};

/// The LEI of the legal entity whose chief executive holds this credential.
fn chief_executive_of(credential: &Credential, held: &Held, root: Root) -> Result<String, String> {
    let policy = Policy {
        types: Some(vec![Kind::Oor]),
        roles: Some(vec!["Chief Executive Officer".into()]),
        ..Policy::new(vec![root])
    };
    let verdict = judge(credential, held, &policy, None);
    match verdict.facts {
        Some(facts) => Ok(facts.lei),
        None => {
            let failed = verdict.first_failure().expect("a refusal names a rule");
            Err(format!("{}: {}", failed.rule, failed.detail))
        }
    }
}
```

`Held` is openkeri's: the key event logs, the registries and the credentials
the verifier holds. The crate has the six published schemas in it, reads no
clock and opens no connection.

From the command line, with `openkeri-cli`:

```sh
openkeri log import root.cesr
openkeri vlei verify oor.cesr --root <GLEIF root> --external <GEDA>
```

## The policy

| Field | Asks | Without it |
|---|---|---|
| `roots` | the root identifier, and the external identifiers (GEDAs) under it that may issue QVI credentials | no vLEI is valid |
| `types` | one of these types | every type |
| `roles` | one of these roles, letter for letter | every role |
| `leis` | one of these LEIs | every LEI |
| `max_age` | each registry in the chain was asked for its state no longer ago than this | not checked, and the verdict lists that |
| `key_rules` | whether a broken rule on how issuers keep their keys refuses the vLEI, or is only reported | it refuses |

**The caller names the root and the GEDA.** The root delegates other
identifiers too, and GLEIF's internal one may issue no QVI credential. A log does not show which is which. The crate holds no list of trusted identifiers.

## The verdict

`Verdict` has the answer (`ok`), what the vLEI states where it is valid
(`facts`: the type, the LEI, the role, the holder, the QVI, the GEDA and the
root), and the evidence:

- each rule for each credential of the chain, from the top down, as held,
  failed, reported or not reached. The first that failed is the cause;
- each revoked credential, with the date its revocation states;
- `state_as_of`: the earliest time a registry of the chain was asked for;
- `unchecked`: what the verdict does not vouch for, in words.

It fails closed: a rule that nothing shows to hold has failed. `to_json` gives
all of it without the person's name.

## The rules

[`tests/RULES.md`](https://github.com/bizarc/openkeri/blob/main/tests/RULES.md#the-rules-of-a-vlei)
lists each rule with the test that breaks it alone.

| About | Rules |
|---|---|
| One credential | `type`, `disclosed`, `schema`, `digests`, `rules` |
| The chain | `chain`, `external-issuer`, `root-delegation`, `qvi-delegation`, `issuer`, `authorization-recipient` |
| What it states | `lei`, `lei-chain`, `grace-period`, `holder`, `named`, `authorized-holder`, `authorized-name`, `authorized-role` |
| Its state | `not-revoked`, `verifies`, `state-age` |
| The caller's policy | `accepted-type`, `accepted-role`, `accepted-lei` |
| Issuers' keys | `gleif-keys`, `gleif-witnesses`, `qvi-keys`, `qvi-witnesses`, `qvi-delegates`, `le-keys`, `signing-keys` |

`Rule::asks` states each one, and `Rule::source` names its place in the EGF.

| Credential | Issued by | To | Its one edge |
|---|---|---|---|
| `qvi` | a GEDA | the QVI | none |
| `le` | the QVI | the legal entity | `qvi` |
| `oor-auth`, `ecr-auth` | the legal entity | the QVI that issued its `le` | `le` |
| `oor` | the QVI | the person | `auth`, to an `oor-auth` |
| `ecr` | the QVI | the person | `auth`, to an `ecr-auth` |
| `ecr` | the legal entity | the person | `le` |

## What a production vLEI must have

openkeri applies the KERI, ACDC and CESR specifications strictly, and this crate
applies the EGF the same way. A credential, a log or a signature that breaks a
rule is refused, whoever issued it, and there is no list of exceptions. Being
issued in production, or accepted by other software, does not make a credential
valid here. For one to be valid, all of these must be true:

1. **Every credential of the chain, the QVI's included, states rules whose
   digest is right.** The section is given in full with its own digest, or by
   that digest alone:

   | Types | Digest of the published rules |
   |---|---|
   | `qvi`, `le`, `oor-auth`, `oor` | `EGZ97EjPSINR-O-KHDN_uw4fdrTxeuRXrqT5ZHHQJujQ` |
   | `ecr-auth` | `EKHMDCNFlMBaMdDOq5Pf_vGMxkTqrDMrTx_28cZZJCcW` |
   | `ecr` | `EIfq_m1DI2IQ1MgHhUl9sq3IQ_PJP9WQ1LhbMscngDCB` |

   GLEIF's issuing scripts
   ([GLEIF-IT/gar](https://github.com/GLEIF-IT/gar), read on 24 December 2026)
   state `EDIai3Wkd-Z_4cezz9nYEcCK3KNH5saLvZoS_84JL6NU` for every type, and it
   is the digest of none of them. The ACDC specification makes a section's `d`
   the digest of the section. openkeri does not read a credential that breaks
   this, and the rule `rules` refuses the digest where it stands alone. Each
   credential of a chain issued that way must be issued again.
2. **It uses the six published schemas**, by the digests in
   [`Kind::schema`](https://docs.rs/openkeri-vlei). An earlier version of a
   schema is another type.
3. **The chain is consistent.** Each issuer is the holder of the credential
   above. The LEI, the person's identifier and name, and the role agree from the
   authorization to the role credential.
4. **The issuers keep their keys as the EGF asks**, or the caller sets
   `KeyRules::Reported`. The root and the GEDA have two keys or more, of which
   none signs alone, and five witnesses or more with a sufficient threshold. The QVI
   has three keys or more, such a witness pool or a ledger registrar, and states
   `DND`.
5. **Nothing in the chain is revoked.** A QVI credential that is revoked
   refuses every credential below it at once.
6. **The verifier holds the logs** of the root, the GEDA, the QVI and the legal
   entity, and each registry of the chain, as they stand now.

## What it leaves out

- **Who presents the credential.** The verdict gives the holder's identifier. The
  caller asks for a signature by it.
- **The LEI's own status.** The crate checks the form and the check digits, and
  does not ask GLEIF's register whether the LEI is active.
- **What no log shows**, such as how an issuer checked a person's identity.
- **A grace period.** The EGF says that a credential under a revoked one must
  not verify (QVI framework, 9.3), and elsewhere gives a QVI 90 days. The crate
  follows the first, which is the stricter.
- **The authorization of a role the legal entity issues itself.** The EGF asks for
  one, and the schema has no edge to name it. `unchecked` lists it.

## The schemas

`schemas/` holds the six schemas of
[WebOfTrust/vLEI](https://github.com/WebOfTrust/vLEI) at commit
`6e1a33ddbf1537d1c7e12dc0dae409c2a58ffafa` (Apache-2.0), byte for byte. The files
of [GLEIF-IT/vLEI-schema](https://github.com/GLEIF-IT/vLEI-schema), which the EGF
names, were the same on 24 December 2026.

## Tests

`cargo test -p openkeri-vlei` makes a chain that keeps every rule, and then
breaks each rule alone. [`RESULTS.md`](RESULTS.md) lists what was run and what it
does not show.
