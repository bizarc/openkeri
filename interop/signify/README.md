# KERIA and Signify-TS against this crate's witness

The `keria` job in `.github/workflows/ci.yml` runs KERIA and Signify-TS
against this crate's witness (`openkeri-serve`), as a vLEI issuer uses them.
`flow.mjs` drives Signify-TS. The job runs on each pull request and weekly.

## Versions

The `keria-versions` job picks the pairs:

- the versions GLEIF recommends for vLEI issuers: KERIA 0.4.4 with
  Signify-TS 0.4.1;
- the newest KERIA with the newest Signify-TS, where that is another pair.
  KERIA's newest is the highest tag of the form 1.2.3 of `gleif/keria` on
  Docker Hub, so `latest` and the `-dev` and `-rc` tags are left out.
  Signify-TS's newest is the version `npm view signify-ts version` gives.

On 21 December 2026 the newest are KERIA 0.4.7 and Signify-TS 0.4.1, so the
job runs twice: KERIA 0.4.4 and KERIA 0.4.7, each with Signify-TS 0.4.1.

KERIA is GLEIF's image (GitHub `GLEIF-IT/keria`). KERIA 0.4.4 carries GLEIF's
keripy 1.2.17, and KERIA 0.4.7 carries 1.2.19.

## The flow

The witness and KERIA run on one machine, KERIA in Docker on the host's
network, so each reaches the others at 127.0.0.1. The witness listens on
port 5652. KERIA listens on 3901 (admin), 3902 (its agents' address) and 3903
(boot). Its configuration gives the witness's introduction to each agent it
boots (`iurls`).

`flow.mjs` then:

1. boots and connects two agents in KERIA, an issuer and a holder, and has
   each resolve the witness's introduction;
2. incepts the issuer and the holder, each with this crate's witness as its
   only witness (toad 1), and gives each agent the `agent` role;
3. rotates the issuer, then makes an interaction event;
4. has the holder resolve the issuer's witness introduction
   (`/oobi/{issuer}/witness/{witness}`), and checks that the holder holds the
   issuer at sequence number 2, through the rotation;
5. has each party resolve the other's agent introduction;
6. resolves the schema's introduction in both agents;
7. creates a registry with no backers;
8. issues a credential to the holder;
9. grants it to the holder over IPEX; the holder admits, and the issuer sees
   the admit;
10. checks that the holder holds the credential;
11. revokes it.

Each step waits for KERIA's operation, at most 90 seconds, and the script
stops at the first error. The whole script has 15 minutes.

Then the job checks this crate's side:

- the witness holds the issuer's six events (inception, rotation,
  interaction, and the anchors of the registry, the issuance and the
  revocation), with its receipt for each;
- the witness holds the registry's inception, the issuance and the
  revocation (`GET /query?typ=tel`);
- the command line (`openkeri`), resolving the issuer's introduction at the
  witness, holds the log, with the rotation at sequence number 1;
- the command line verifies the credential, issued, from the stream KERIA
  exports after the issuance, and from the witness's log and registry events
  with the credential; and revoked, from the same two sources after the
  revocation.

The job then runs `take-over.mjs`: a Signify wallet takes over an identifier
after its exit rotation. [`interop/exit/README.md`](../exit/README.md) lists
that flow.

## Decisions

**The schema.** The schema is `openkeri-net/tests/data/schema.json`, the
one the `keripy` job uses. Its `$id` is its SAID. `flow.mjs` serves it at
`/oobi/{said}` on port 7723 with the content type `application/schema+json`,
as the vLEI server does. No vLEI server runs.

**IPEX between agents.** A holder that knows the issuer only by its witness
introduction sends its admit to the witness's mailbox, and KERIA 0.4.4 reads
no witness mailbox. So each party resolves the other's agent introduction for
IPEX. The holder takes the issuer's log from the witness first, so the log is
still checked through this crate's witness.

**The holder also uses the witness.** The pass bar asks only for the issuer's
events. The holder uses the witness too, as a vLEI holder does.

**Verified from two sources.** KERIA's export carries the issuer's log and
the registry's events as KERIA holds them. The witness's stream carries them as
the witness holds them, so the revoked check shows that the revocation reached
the witness. The credential itself comes from KERIA in both.

**A store for each check.** The command line verifies each stream in a store
of its own, holding the schema and nothing else.

**No lock file.** `package.json` names Signify-TS 0.4.1. The job sets the
version of its pair before `npm install`, so no lock file is kept, and
Signify-TS's own dependencies are taken at the newest versions its ranges
allow.

## Running it by hand

With the witness and KERIA started as the job starts them:

```sh
cd interop/signify
npm install
WITNESS_ID=B... OUT=/tmp/signify \
  SCHEMA_FILE=../../openkeri-net/tests/data/schema.json node flow.mjs
```
