# ACDC version 2 vectors made with keripy

`v1.json` holds ACDC version 2 messages made by keripy, the reference
implementation (WebOfTrust/keripy, Apache-2.0). This crate's own script makes
them: `tools/acdc-vectors/acdc_v2_keripy.py`. No byte is written by hand.
`tests/acdc_v2_keripy.rs` holds this crate to them.

## The keripy they come from

keripy **2.1.0.dev3** from PyPI (`keri==2.1.0.dev3`, the sdist with sha256
`5fd0bba9fba8e1e4e848a78c31bb363bb97c745ed55f8649b3b3b912a709003b`). Its
Python source is the same as commit `a54285255566d1ea2d69fbc8837b01e8cecd4bc5`
of WebOfTrust/keripy, 15 December 2026. This README cites keripy's source at that commit.

It is pinned for these reasons:

- keripy 1.x writes ACDC version 1 only. ACDC version 2 is in the 2.x line,
  which PyPI has only as `.dev` releases.
- 2.1.0.dev3 is the newest release on PyPI. It has a builder for each message
  type in `keri.acdc.messaging`, and the most compact form in `SerderACDC`,
  `Compactor` and `Aggor`.
- A PyPI release can be installed with hashes. A commit cannot be installed
  that way.

`tools/acdc-vectors/requirements.txt` pins it and every dependency with
hashes. keripy 2.1.0.dev3 needs Python 3.14 and the libsodium library.

## Making them again

```sh
python3.14 -m venv "$TMPDIR/acdc-vectors"
"$TMPDIR/acdc-vectors/bin/pip" install --require-hashes -r tools/acdc-vectors/requirements.txt
"$TMPDIR/acdc-vectors/bin/python" tools/acdc-vectors/acdc_v2_keripy.py --write
```

`--check` makes them again and fails if `v1.json` differs. CI runs it in the
`acdc-vectors` job. Salts, nonces and dates are fixed, so each run makes the
same bytes. The script also has keripy read back each message it made.

## What each vector holds

Each vector has its name, its kind (`JSON`, `CBOR`, `MGPK` or `CESR`), its
message type, its form, the bytes as hex and as text where they are text, the
digest, the version string, the size and the field values. A credential also
has the digest of each section in its most compact form. Where keripy made
another form of the same credential, the vector names it.

Each variant below is made in all four kinds: 37 variants, 148 vectors. Every
section block is given to keripy with its digests filled in by keripy's
`Compactor`, except in `acm-unfilled`.

| Variant | What it covers |
|---|---|
| `acm-targeted` | Every section in full: the schema block, attributes with an issuee and a nested block, edges with a nested group and operators, nested rules |
| `acm-targeted-compact` | Its most compact form: each section is its digest |
| `acm-from-digests` | The same credential built from the section digests; the same bytes as the compact form |
| `acm-schema-digest` | The schema as its digest, every other section in full: the form this crate's writer makes |
| `acm-untargeted`, `-compact` | Attributes with no issuee; no nonce, registry, edges or rules |
| `acm-rules-only`, `-compact` | Untargeted attributes and rules, with no edges |
| `acm-edges-only`, `-compact` | Targeted attributes and edges, with no rules |
| `acm-no-type` | `acm-targeted` with no `t` field |
| `acm-issuee-last` | The issuee `i` last in the attribute section, where keripy's `iseaid` puts it |
| `acm-metadata` | A metadata credential: an empty `u` and an empty attribute section |
| `acm-unfilled` | What keripy makes from blocks whose `d` is empty (see D1) |
| `acm-partial-rules` | Only the rule section in full |
| `acm-partial-attributes` | Only the attribute section in full |
| `acm-partial-schema-edges` | The schema and the edge section in full |
| `acm-partial-nested` | The attribute section in full, with its nested block as its digest |
| `acm-aggregate`, `-compact` | An aggregate section `A` of four blinded blocks, with edges and rules |
| `acm-aggregate-selective-one` | Only the issuee block of the aggregate in full |
| `acm-aggregate-selective-two` | Two blocks of the aggregate in full |
| `acm-aggregate-selective-none` | Every block of the aggregate as its digest |
| `act`, `act-compact` | Fixed fields with an attribute section |
| `act-empty` | Fixed fields with an empty nonce, registry, edge and rule section |
| `acg`, `acg-compact` | Fixed fields with an aggregate section |
| `acg-selective` | Two blocks of the aggregate in full |
| `sch`, `att`, `edg`, `rul` | Each section of `acm-targeted` as a message of its own |
| `agg` | The aggregate section of `acm-aggregate` as a message of its own |
| `rip` | A registry's inception |
| `bup` | A blinded update, with the blinded state block and the salt it comes from |
| `upd` | An update in the open (keripy marks `upd` deprecated) |

Two attribute values, `-leading-dash-text` and `Advanced-grade1`, and the
schema's `ACDC_acm_message`, are Base64 text that keripy writes with an escape
in the CESR-native form.

## What the test asks of each vector

- Read the bytes and verify the digest, and the digest of each section.
- Serialize what was read again, byte for byte.
- Where this crate has a writer for the form, build it from the same field
  values, byte for byte: `credential_as` for `acm`, `fixed` for `act` and
  `acg`, `disclose` for the partial and selective forms, `section` for the
  section messages, and `incept`, `update` and `blind_update` for the registry
  events.
- Compact an expanded form to keripy's compact form, and expand a compact or
  partial form to keripy's expanded form.

All of them pass, except the vectors in the table below.

## Where keripy differs from the specification

The specification is the ACDC specification of the Trust over IP KERI Suite
Working Group, `spec/spec-body.md` at commit `f0bd097de318` (28 August 2026),
the text that `conformance/acdc.md` reads. keripy is cited at commit
`a54285255566`. The test refuses each vector here and checks the exact error.

| | What keripy does | What the specification says | keripy source | Confidence |
|---|---|---|---|---|
| D1 | `acdcmap`, `acdcatt` and `acdcagg` compute the credential's digest over its most compact form, and leave the `d` of each block as they are given it. A block given with an empty `d` keeps it, and `iseaid` adds `i` to a block after its `d` is made. keripy reads these back: its reader never checks a block's own digest. With a wrong digest of the right length in an attribute block, keripy still reads the credential. | "Most compact form SAID": each compactable block "MUST have only one SAID", and to verify "expand a given block, verify its SAID, expand its enclosed blocks, verify their SAIDs". | `src/keri/acdc/messaging.py:178`, `:199`; `src/keri/core/serdering.py:3036` and `:3145` (only a copy is compacted); `:2903`-`2906` (the reader compares bytes only); `src/keri/core/mapping.py:1002` (each block's digest is computed again, not checked) | High. The vectors show it in all four kinds. The reading of a wrong digest was tried by hand with keripy 2.1.0.dev3. This crate refuses `acm-unfilled`. From the same fields, its writer makes the credential with every block's digest filled in and keripy's top-level digest. |
| D2 | keripy writes a CESR-native `acm` field map with no `t`, and reads it back. | "Message Type Field" and "ACDC Message Fields": the message type "MUST appear in all native CESR messages; it MAY only not appear in non-CESR-native serialization kinds of `acm` type messages". The section on `acm` in CESR native format lists `t` as optional, against this. | `src/keri/acdc/messaging.py:172`; `src/keri/core/serdering.py:1829`, `:1843` | Medium. The specification says it three times and contradicts it twice. This crate follows the MUST, as `conformance/acdc.md` records. It refuses `acm-no-type-cesr` and reads `acm-no-type` in JSON, CBOR and MessagePack. |

## A defect found and fixed in this crate

keripy writes Base64 text in a CESR-native map with an escape. Where the text
starts with `A` and has no filler or one `A` of it, or starts with `-`, keripy
writes `-` before it, and a reader strips one leading `-`
(`src/keri/core/coring.py:3156` and `:3075`). The CESR specification gives no
rule for this. This crate wrote such text as bytes, and read back keripy's
escape as part of the text: the schema's `ACDC_acm_message` came back as
`-ACDC_acm_message`. The schema's digest was then not keripy's. `src/native.rs`
now writes and reads the escape as keripy does.

## What keripy did not make, and why

- keripy makes every variant above in every kind. The script records any
  refusal in `unmade`, which is empty.
- keripy's builders need some inputs filled in that the specification leaves
  to the writer. `sectionate` checks each section's digest, so it is given the
  sections filled (`src/keri/core/serdering.py:3119`). keripy's CESR-native
  writer checks the aggregate list as it writes it
  (`src/keri/core/serdering.py:1896`), so the list is given filled by `Aggor`.
  Given empty digests there, keripy refuses.
- The type `ace` is in keripy's field table, with `ri` in place of `rd`. The
  specification has no `ace`, so there is no vector of it.
- keripy has no builder for an aggregate whose identifier is a Merkle root, or
  for a metadata credential with the attribute section missing. Neither is made.
