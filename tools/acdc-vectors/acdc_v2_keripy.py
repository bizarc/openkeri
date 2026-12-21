#!/usr/bin/env python3
"""Make ACDC version 2 vectors with keripy, for openkeri's tests.

Every vector here is made by keripy (the version pinned in requirements.txt):
its message builders in keri.acdc.messaging, its SerderACDC, and its Compactor,
Aggor and Blinder. Nothing is written by hand. Salts, nonces and dates are
fixed, so the output is the same on every run.

    acdc_v2_keripy.py --write   writes tests/data/acdc-v2-keripy/v1.json
    acdc_v2_keripy.py --check   fails if that file is not what keripy makes now

The README beside the vectors says what each vector covers.
"""

import argparse
import copy
import difflib
import json
import pathlib
import sys

import keri
from keri import Ilks, Kinds
from keri.acdc import messaging
from keri.core import Aggor, Blinder, Compactor, Diger, Mapper, Noncer, SerderACDC

OUT = pathlib.Path(__file__).resolve().parents[2] / "tests" / "data" / "acdc-v2-keripy" / "v1.json"
PINNED = "2.1.0-dev3"

KINDS = [Kinds.json, Kinds.cbor, Kinds.mgpk, Kinds.cesr]


def said_of(text):
    """A Blake3-256 digest of some fixed text: an identifier or a digest to point at."""
    return Diger(ser=text.encode()).qb64


ISSUER = said_of("openkeri acdc v2 vectors: issuer")
ISSUEE = said_of("openkeri acdc v2 vectors: issuee")
# 16 raw bytes each, so each nonce is a 128-bit salt primitive ('0A').
RAWS = [b"acdcv2vectors%03d" % i for i in range(32)]
NONCES = [Noncer(raw=raw).qb64 for raw in RAWS]
STAMP = "2025-07-04T17:50:00.000000+00:00"
LATER = "2025-08-01T18:06:10.988921+00:00"


def attributes(issuee=True, nested=True):
    """An attribute section: d, u, then the issuee where it is targeted."""
    block = {"d": "", "u": NONCES[1]}
    if issuee:
        block["i"] = ISSUEE
    block["dt"] = STAMP
    block["name"] = "Zoe Doe"
    block["score"] = 96
    # Base64 text that keripy writes with its '-' escape in the CESR-native form: one that
    # starts with '-', and one that starts with 'A' with one character of filler.
    block["motto"] = "-leading-dash-text"
    block["rank"] = "Advanced-grade1"
    if nested:
        block["contact"] = {"d": "", "u": NONCES[2], "first": "Zoe", "last": "Doe"}
    return block


def edges():
    """An edge section with a nested group and operators on edges and groups."""
    return {
        "d": "",
        "u": NONCES[3],
        "o": "OR",
        "work": {
            "d": "",
            "u": NONCES[4],
            "n": said_of("far credential: work"),
            "s": said_of("far schema: work"),
            "o": ["NI2I", "NOT"],
        },
        "school": {
            "d": "",
            "o": "AND",
            "diploma": {
                "d": "",
                "u": NONCES[5],
                "n": said_of("far credential: diploma"),
                "s": said_of("far schema: diploma"),
                "o": "I2I",
            },
            "transcript": {
                "n": said_of("far credential: transcript"),
                "s": said_of("far schema: transcript"),
            },
        },
    }


def rules():
    """A rule section with nested clauses, as keripy's own tests write them."""
    return {
        "d": "",
        "u": NONCES[6],
        "disclaimers": {
            "d": "",
            "u": NONCES[7],
            "l": "Issuer disclaimers:",
            "warranty": {"d": "", "u": NONCES[8], "l": "AS IS"},
            "liability": {"d": "", "u": NONCES[9], "l": "No Liability"},
        },
        "permittedUse": {"d": "", "u": NONCES[10], "l": "Non-commercial"},
    }


def aggregate():
    """The list of an aggregate section: blinded blocks, each with its own nonce."""
    return [
        "",
        {"d": "", "u": NONCES[11], "i": ISSUEE},
        {"d": "", "u": NONCES[12], "name": "Zoe Doe"},
        {"d": "", "u": NONCES[13], "score": 96},
        {"d": "", "u": NONCES[14], "role": "student"},
    ]


def made_aggregate(kind):
    """The aggregate list with its identifier and block digests filled in by keripy's
    Aggor. keripy's CESR-native writer needs them filled before the message is made."""
    return Aggor(ael=aggregate(), makify=True, kind=kind).ael


def registry(kind):
    return messaging.regcept(ISSUER, uuid=NONCES[0], stamp=STAMP, kind=kind).said


class Maker:
    def __init__(self):
        self.vectors = []
        self.unmade = []

    def record(self, name, kind, serder, form, covers, **more):
        raw = bytes(serder.raw)
        # keripy must read back what it made, with the same field values.
        again = SerderACDC(raw=bytearray(raw))
        if bytes(again.raw) != raw or again.said != serder.said:
            raise ValueError(f"keripy does not read back {name}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        entry = {
            "name": name,
            "kind": kind,
            "ilk": serder.ilk,
            "form": form,
            "covers": covers,
            "said": serder.said,
            "version": serder.sad["v"],
            "size": len(raw),
            "hex": raw.hex(),
            "text": text,
            "sad": serder.sad,
        }
        entry.update(more)
        self.vectors.append(entry)
        return serder

    def attempt(self, name, kind, make):
        """Runs a maker; what keripy refuses is recorded, never written by hand."""
        try:
            return make()
        except Exception as ex:  # keripy's refusal is the record
            self.unmade.append({"name": name, "kind": kind,
                                "error": f"{type(ex).__name__}: {ex}"})
            return None


def compact_saids(serder):
    """Each section's digest in the most compact form of this credential."""
    compact = SerderACDC(sad=copy.deepcopy(serder.sad), makify=True, compactify=True)
    out = {}
    for label in ("s", "a", "A", "e", "r"):
        if isinstance(compact.sad.get(label), str) and compact.sad[label]:
            out[label] = compact.sad[label]
    return out


def filled(block, kind):
    """A block with the digest of every block in it filled in, innermost first: the fully
    expanded partial of keripy's Compactor. keripy's message builders compute a
    credential's digest over its most compact form, and leave each block's own 'd' as they
    are given it, so the blocks are given to them filled."""
    compactor = Compactor(mad=copy.deepcopy(block), makify=True, kind=kind)
    compactor.compact()
    compactor.expand(greedy=True)
    return copy.deepcopy(list(compactor.partials.values())[-1].mad)


def credentials(maker, kind):
    k = kind.lower()
    regid = registry(kind)
    schema = messaging.acmSchemaDefault(kind=kind)[1]

    def attrs(**given):
        return filled(attributes(**given), kind)

    def edgs():
        return filled(edges(), kind)

    def ruls():
        return filled(rules(), kind)

    def acm(compactify=False, **given):
        args = dict(uuid=NONCES[15], regid=regid, schema=copy.deepcopy(schema),
                    attribute=attrs(), edge=edgs(), rule=ruls())
        args.update(given)
        return messaging.acdcmap(ISSUER, kind=kind, compactify=compactify, **args)

    # Every section in full, and the most compact form of the same credential.
    full = maker.attempt(f"acm-targeted-{k}", kind, acm)
    if full is None:
        return
    sections = compact_saids(full)
    maker.record(f"acm-targeted-{k}", kind, full, "expanded",
                 "acm, every section in full: the schema block, targeted attributes with a "
                 "nested block, edges with a nested group and operators, nested rules",
                 compact=f"acm-targeted-compact-{k}", sections=sections)
    maker.record(f"acm-targeted-compact-{k}", kind, acm(compactify=True), "compact",
                 "the most compact form of acm-targeted: each section is its digest",
                 expanded=f"acm-targeted-{k}", sections=sections)

    bare = maker.attempt(f"acm-from-digests-{k}", kind, lambda: acm(
        schema=sections["s"], attribute=sections["a"], edge=sections["e"],
        rule=sections["r"]))
    if bare is not None:
        maker.record(f"acm-from-digests-{k}", kind, bare, "compact",
                     "acm-targeted built from its section digests alone; the same bytes as "
                     "its compact form", expanded=f"acm-targeted-{k}", sections=sections)

    written = maker.attempt(f"acm-schema-digest-{k}", kind, lambda: acm(schema=sections["s"]))
    if written is not None:
        maker.record(f"acm-schema-digest-{k}", kind, written, "partial",
                     "acm-targeted with the schema as its digest and every other section in "
                     "full", expanded=f"acm-targeted-{k}", disclose=["a", "e", "r"],
                     sections=sections)

    def pair(name, covers, **given):
        made = maker.attempt(f"{name}-{k}", kind, lambda: acm(**given))
        if made is None:
            return None
        found = compact_saids(made)
        maker.record(f"{name}-{k}", kind, made, "expanded", covers,
                     compact=f"{name}-compact-{k}", sections=found)
        maker.record(f"{name}-compact-{k}", kind, acm(compactify=True, **given), "compact",
                     f"the most compact form of {name}", expanded=f"{name}-{k}",
                     sections=found)
        return made

    pair("acm-untargeted",
         "acm, untargeted attributes, and no nonce, registry, edges or rules",
         uuid=None, regid=None, attribute=attrs(issuee=False, nested=False), edge=None,
         rule=None)
    pair("acm-rules-only", "acm, untargeted attributes and rules, with no edges",
         attribute=attrs(issuee=False, nested=False), edge=None)
    pair("acm-edges-only", "acm, targeted attributes and edges, with no rules", rule=None)

    no_type = maker.attempt(f"acm-no-type-{k}", kind, lambda: acm(ilk=None))
    if no_type is not None:
        maker.record(f"acm-no-type-{k}", kind, no_type, "expanded",
                     "acm-targeted with no 't' field: a credential of the implicit type acm",
                     sections=compact_saids(no_type))

    def issuee_last():
        block = attributes(issuee=False, nested=False)
        block["i"] = ISSUEE
        return acm(schema=sections["s"], attribute=filled(block, kind), edge=None, rule=None)

    last = maker.attempt(f"acm-issuee-last-{k}", kind, issuee_last)
    if last is not None:
        maker.record(f"acm-issuee-last-{k}", kind, last, "expanded",
                     "acm with the issuee 'i' last in the attribute section, where keripy's "
                     "'iseaid' argument puts it", sections=compact_saids(last))

    # A metadata credential: an empty top-level nonce and an empty attribute section. keripy
    # has no builder of its own for one; its acdcmap takes these values.
    meta = maker.attempt(f"acm-metadata-{k}", kind, lambda: acm(
        uuid="", schema=sections["s"], attribute={}))
    if meta is not None:
        maker.record(f"acm-metadata-{k}", kind, meta, "expanded",
                     "a metadata acm: an empty 'u' and an empty attribute section, with the "
                     "registry, edges and rules of acm-targeted", sections=compact_saids(meta))

    # keripy used as its builders allow: blocks given with empty digests stay empty.
    unfilled = maker.attempt(f"acm-unfilled-{k}", kind, lambda: messaging.acdcmap(
        ISSUER, uuid=NONCES[15], regid=regid, schema=sections["s"],
        attribute=attributes(nested=False), rule=rules(), kind=kind))
    if unfilled is not None:
        maker.record(f"acm-unfilled-{k}", kind, unfilled, "keripy-only",
                     "acm that keripy makes from blocks with empty digests: the credential's "
                     "digest is that of its most compact form, and each block's 'd' stays empty",
                     sections=compact_saids(unfilled))

    # Partial disclosure: some sections in full and the others as their digests.
    digests = dict(schema=sections["s"], attribute=sections["a"], edge=sections["e"],
                   rule=sections["r"])
    for name, paths, covers, given in [
        ("acm-partial-rules", ["r"], "only the rule section in full",
         dict(rule=full.sad["r"])),
        ("acm-partial-attributes", ["a"], "only the attribute section in full",
         dict(attribute=full.sad["a"])),
        ("acm-partial-schema-edges", ["s", "e"], "the schema and the edge section in full",
         dict(schema=full.sad["s"], edge=full.sad["e"])),
    ]:
        args = dict(digests)
        args.update(copy.deepcopy(given))
        made = maker.attempt(f"{name}-{k}", kind, lambda: acm(**args))
        if made is not None:
            maker.record(f"{name}-{k}", kind, made, "partial", f"acm-targeted with {covers}",
                         expanded=f"acm-targeted-{k}", disclose=paths, sections=sections)

    # Partial disclosure inside a section, as keripy's Compactor makes it.
    def nested_partial():
        compactor = Compactor(mad=attributes(), makify=True, kind=kind)
        compactor.compact()
        compactor.expand(greedy=True)
        args = dict(digests)
        args["attribute"] = copy.deepcopy(compactor.partials[("",)].mad)
        return acm(**args)

    made = maker.attempt(f"acm-partial-nested-{k}", kind, nested_partial)
    if made is not None:
        maker.record(f"acm-partial-nested-{k}", kind, made, "partial",
                     "acm-targeted with the attribute section in full and its nested "
                     "'contact' block as its digest (a partial of keripy's Compactor)",
                     expanded=f"acm-targeted-{k}", disclose=["a"], sections=sections)

    # An aggregate of blinded blocks, and its selective disclosures.
    def acm_agg(compactify=False, aggregate_=None):
        return messaging.acdcmap(
            ISSUER, uuid=NONCES[16], regid=regid, schema=sections["s"],
            aggregate=aggregate_ if aggregate_ is not None else made_aggregate(kind),
            edge=edgs(), rule=ruls(), kind=kind, compactify=compactify)

    agg = maker.attempt(f"acm-aggregate-{k}", kind, acm_agg)
    asections = {}
    if agg is not None:
        asections = compact_saids(agg)
        maker.record(f"acm-aggregate-{k}", kind, agg, "expanded",
                     "acm with an aggregate section of four blinded blocks in place of "
                     "attributes, with edges and rules", compact=f"acm-aggregate-compact-{k}",
                     sections=asections)
        maker.record(f"acm-aggregate-compact-{k}", kind, acm_agg(compactify=True), "compact",
                     "the most compact form of acm-aggregate: 'A' is its identifier",
                     expanded=f"acm-aggregate-{k}", sections=asections)
        aggor = Aggor(ael=aggregate(), makify=True, kind=kind)
        for name, indices, covers in [
            ("selective-one", [1], "only the issuee block in full"),
            ("selective-two", [2, 4], "the name and role blocks in full"),
            ("selective-none", [], "every block as its digest"),
        ]:
            disclosed, _ = aggor.disclose(indices=indices)
            made = maker.attempt(f"acm-aggregate-{name}-{k}", kind,
                                 lambda: acm_agg(aggregate_=copy.deepcopy(disclosed)))
            if made is not None:
                maker.record(f"acm-aggregate-{name}-{k}", kind, made, "selective",
                             f"acm-aggregate, selectively disclosed: {covers}, the others "
                             "as their digests", expanded=f"acm-aggregate-{k}",
                             disclose_blocks=indices, sections=asections)

    # Fixed fields: act and acg.
    def act_(compactify=False, **given):
        args = dict(uuid=NONCES[15], regid=regid, schema=sections["s"], attribute=attrs(),
                    edge=edgs(), rule=ruls())
        args.update(given)
        return messaging.acdcatt(ISSUER, kind=kind, compactify=compactify, **args)

    act = maker.attempt(f"act-{k}", kind, act_)
    if act is not None:
        tsections = compact_saids(act)
        maker.record(f"act-{k}", kind, act, "expanded",
                     "act: the fields of acm-targeted, fixed, with the schema as its digest",
                     compact=f"act-compact-{k}", sections=tsections, fixed_of=f"acm-targeted-{k}")
        maker.record(f"act-compact-{k}", kind, act_(compactify=True), "compact",
                     "the most compact form of act", expanded=f"act-{k}", sections=tsections)
    empty = maker.attempt(f"act-empty-{k}", kind, lambda: act_(
        uuid=None, regid=None, attribute=attrs(issuee=False, nested=False), edge=None,
        rule=None))
    if empty is not None:
        maker.record(f"act-empty-{k}", kind, empty, "expanded",
                     "act with no nonce, registry, edges or rules: empty text and empty blocks",
                     sections=compact_saids(empty))

    def acg_(compactify=False, aggregate_=None):
        return messaging.acdcagg(
            ISSUER, uuid=NONCES[16], regid=regid, schema=sections["s"],
            aggregate=aggregate_ if aggregate_ is not None else made_aggregate(kind),
            edge=edgs(), rule=ruls(), kind=kind, compactify=compactify)

    acg = maker.attempt(f"acg-{k}", kind, acg_)
    if acg is not None:
        gsections = compact_saids(acg)
        maker.record(f"acg-{k}", kind, acg, "expanded", "acg: the fields of acm-aggregate, fixed",
                     compact=f"acg-compact-{k}", sections=gsections,
                     fixed_of=f"acm-aggregate-{k}")
        maker.record(f"acg-compact-{k}", kind, acg_(compactify=True), "compact",
                     "the most compact form of acg", expanded=f"acg-{k}", sections=gsections)
        disclosed, _ = Aggor(ael=aggregate(), makify=True, kind=kind).disclose(indices=[1, 3])
        made = maker.attempt(f"acg-selective-{k}", kind,
                             lambda: acg_(aggregate_=copy.deepcopy(disclosed)))
        if made is not None:
            maker.record(f"acg-selective-{k}", kind, made, "selective",
                         "acg with the issuee and score blocks in full and the others as "
                         "their digests", expanded=f"acg-{k}", disclose_blocks=[1, 3],
                         sections=gsections)

    # Section messages, as keripy's sectionate makes them from acm-targeted.
    made = maker.attempt(f"sections-{k}", kind, lambda: messaging.sectionate(
        ISSUER, uuid=NONCES[15], regid=regid, schema=copy.deepcopy(full.sad["s"]),
        attribute=copy.deepcopy(full.sad["a"]), edge=copy.deepcopy(full.sad["e"]),
        rule=copy.deepcopy(full.sad["r"]), kind=kind, compactify=True))
    if made is not None:
        _acdc, sch, att, _agg, edg, rul = made
        for label, serder in (("s", sch), ("a", att), ("e", edg), ("r", rul)):
            maker.record(f"{serder.ilk}-{k}", kind, serder, "section",
                         f"the '{label}' section of acm-targeted as a message of its own",
                         section=label, section_said=sections[label],
                         credential=f"acm-targeted-{k}")
    if agg is not None:
        made = maker.attempt(f"agg-{k}", kind,
                             lambda: messaging.sectaggr(made_aggregate(kind), kind=kind))
        if made is not None:
            maker.record(f"agg-{k}", kind, made, "section",
                         "the 'A' section of acm-aggregate as a message of its own",
                         section="A", section_said=asections["A"],
                         credential=f"acm-aggregate-{k}")


def registry_events(maker, kind):
    k = kind.lower()
    rip = maker.attempt(f"rip-{k}", kind, lambda: messaging.regcept(
        ISSUER, uuid=NONCES[0], stamp=STAMP, kind=kind))
    if rip is None:
        return
    maker.record(f"rip-{k}", kind, rip, "registry", "a registry's inception",
                 inputs={"i": ISSUER, "u": NONCES[0], "dt": STAMP})
    acdc_said = [v for v in maker.vectors if v["name"] == f"acm-targeted-{k}"]
    td = acdc_said[0]["said"] if acdc_said else said_of("credential")
    blinder = Blinder.blind(acdc=td, state="issued", salt=NONCES[17], sn=1)
    bup = maker.attempt(f"bup-{k}", kind, lambda: messaging.blindate(
        rip.said, rip.said, blinder.said, sn=1, stamp=LATER, kind=kind))
    if bup is not None:
        maker.record(f"bup-{k}", kind, bup, "registry",
                     "a blinded update: 'b' is the digest of a blinded state block",
                     inputs={"rd": rip.said, "p": rip.said, "n": 1, "dt": LATER,
                             "b": blinder.said},
                     blinded={"salt": NONCES[17], "salt_raw": RAWS[17].decode(), "sn": 1,
                              "tier": "low", "u": blinder.ue,
                              "td": td, "ts": "issued", "said": blinder.said,
                              "qb64": blinder.qb64})
    upd = maker.attempt(f"upd-{k}", kind, lambda: messaging.update(
        rip.said, rip.said, td, "issued", sn=1, stamp=LATER, kind=kind))
    if upd is not None:
        maker.record(f"upd-{k}", kind, upd, "registry",
                     "an update in the open (keripy marks 'upd' deprecated)",
                     inputs={"rd": rip.said, "p": rip.said, "n": 1, "dt": LATER,
                             "td": td, "ts": "issued"})


def make():
    maker = Maker()
    for kind in KINDS:
        credentials(maker, kind)
        registry_events(maker, kind)
    return {
        "source": "keripy (WebOfTrust/keripy, Apache-2.0), made by "
                  "tools/acdc-vectors/acdc_v2_keripy.py",
        "keripy": keri.__version__,
        "issuer": ISSUER,
        "issuee": ISSUEE,
        "nonces": NONCES,
        "vectors": maker.vectors,
        "unmade": maker.unmade,
    }


def dump(data):
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="write the vectors")
    mode.add_argument("--check", action="store_true",
                      help="fail if the vectors are not what keripy makes")
    args = parser.parse_args()
    if keri.__version__ != PINNED:
        sys.exit(f"keripy {keri.__version__} is installed; the vectors are made with {PINNED}")
    text = dump(make())
    if args.write:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(text, encoding="utf-8")
        print(f"wrote {OUT}")
        return
    held = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
    if held != text:
        sys.stdout.writelines(difflib.unified_diff(
            held.splitlines(keepends=True), text.splitlines(keepends=True),
            "held", "made", n=1))
        sys.exit(f"{OUT} is not what keripy {PINNED} makes; run with --write")
    print(f"{OUT} is what keripy {PINNED} makes")


if __name__ == "__main__":
    main()
