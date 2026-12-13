# Conformance

How the crate stands against the three specifications, one row per
requirement. Row K0 of `ROADMAP.md` produced these tables on 6 December
2026 by reading each specification in full against the crate's source and
tests. Each row gives the section, the requirement, its level, the crate's
status, the test or source file that shows it, and the roadmap row that
builds what is lacking.

| specification | table | requirements | done | partial | missing |
|---|---|---|---|---|---|
| KERI | [`conformance/keri.md`](conformance/keri.md) | 210 | 208 | 1 | 1 |
| CESR | [`conformance/cesr.md`](conformance/cesr.md) | 113 | 110 | 3 | 0 |
| ACDC | [`conformance/acdc.md`](conformance/acdc.md) | 167 | 165 | 0 | 0 |

Two ACDC requirements are out of scope.

Row K19 built limits of the JSON interface, which no specification
defines: records given as they change, and messages that are not text. It
moved no row of the tables. Row K20 read a store through and wiped secrets
from memory, which no specification requires either, and moved no row.
Row K21 answered keripy's transaction state query, which is keripy's and
in no specification, and kept a mailbox's waiting queries in its store. It
moved no row. Row K23 added a witness's codes, which are the KERI
Foundation's witness's and keripy's client's and in no specification;
keripy's requests that a watcher watch an identifier, which are keripy's
and in no specification; and openkeri's own requests that an observer
follow a registry, since no specification or implementation defines one.
It moved no row. The ACDC rows on blinded state stay done: the specification
has the discloser unblind the state, and no registry service serve the
block ("Blinded State Disclosure").

## Reading the tables

- **The `row` column names the roadmap's rows as they are now.** Since row
  K4 a row that is partial or missing names the row of `ROADMAP.md` that
  builds it. A row that names K2 or K3, which are built, is what that row
  left carried and why is in its evidence. The notes under each table
  ("What the roadmap missed or misordered") were written at row K0 against
  the roadmap as it stood before the read, and keep the old names:

  | in the notes | now |
  |---|---|
  | K1 (code tables, binary domain, stream reader, CBOR, MessagePack) | K2 |
  | K2 (algorithms) | K3 |
  | K3 (key event log) | K5; the rules broken today are K1 |
  | K4 (registries with backers) | K9 |
  | K5 (ACDC) | K6; the verification holes are K1 |
  | K6 (messages) | K7 |
  | K7 (protocols) | K8 |
  | K8 (version 2 formats) | K4; the version 2 count table is K2; the specification's registry is K6 |
  | K9 (key keeping) | K10; salt-derived nonces are K6 |
  | `new` | named in `ROADMAP.md` under the row that takes it |

- **`unverified`** marks a row that rests on keripy's practice or on
  memory, not on text that was read. There are few, mostly in the CESR
  table, where the version 1 count codes are keripy's.
- **What was not read:** the figures and the documents the specifications
  refer to. The IPEX and PTEL drafts of 2023 were read for the ACDC table;
  the ACDC specification cites neither.
- **A status is a reading of the source, not a test run.** `done` names the
  test or file that shows it. Each row is checked again when its roadmap
  row is built, and the table is updated in the same change.
