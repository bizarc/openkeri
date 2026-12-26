#!/usr/bin/env python3
"""The exchange of did:webs files with the reference implementation, did-webs-resolver.

  make DIR        The reference makes an identifier, designates two addresses for it and
                  generates did.json and keri.cesr. They are written to DIR with did.txt, the
                  did:webs, for openkeri-webs/tests/reference.rs to read.
  check DIR DID   DIR has the did.json and keri.cesr that `openkeri did webs publish` wrote for
                  DID. keripy takes the stream in, the reference lists the designated aliases
                  from it and generates its own document, and that document differs from
                  did.json in the known ways and in no other.

The reference is behind the specification it implements: its document has no `controller`,
`authentication` or `assertionMethod`, its `alsoKnownAs` lists every designated alias as the
credential has it, the identifier itself among them, and it has no `did:keri` alias. So each
side refuses the other's did.json, and this script holds the difference to exactly that.
"""

import json
import sys
from pathlib import Path

from hio.base import doing
from keri import core
from keri.app import grouping, habbing
from keri.core import coring, eventing, serdering
from keri.vdr import credentialing, verifying

from dws.core import artifacting, didding, resolving, schemaing

HERE = Path(__file__).resolve().parent
EXAMPLE = HERE.parent.parent / "openkeri-webs" / "tests" / "vectors" / "reference-designated-aliases.json"
DT = "2026-12-25T10:00:00.000000+00:00"


def fail(why):
    print(f"FAILED: {why}", file=sys.stderr)
    sys.exit(1)


def aliases(aid):
    """Two addresses, each as a did:webs and as a did:web."""
    places = [f"example.com:{aid}", f"foo.example%3A8443:users:{aid}"]
    ids = []
    for place in places:
        ids += [f"did:webs:{place}", f"did:web:{place}"]
    return ids


def issue(hby, rgy, hab, ids):
    """Issues a designated aliases credential from a new registry of `hab`, as kli does."""
    counselor = grouping.Counselor(hby=hby)
    registrar = credentialing.Registrar(hby=hby, rgy=rgy, counselor=counselor)
    verifier = verifying.Verifier(hby=hby, reger=rgy.reger)
    credentialer = credentialing.Credentialer(hby=hby, rgy=rgy, registrar=registrar, verifier=verifier)
    doers = [habbing.HaberyDoer(habery=hby), counselor, registrar, credentialer, credentialing.RegeryDoer(rgy=rgy)]
    doist = doing.Doist(limit=1.0, tock=0.03125, real=True)
    deeds = doist.enter(doers=doers)

    registry = rgy.makeRegistry(prefix=hab.pre, name=hab.name, noBackers=True)
    seal = eventing.SealEvent(registry.regk, "0", registry.regd)._asdict()
    anchor = serdering.SerderKERI(raw=bytes(hab.interact(data=[seal])))
    registrar.incept(iserder=registry.vcp, anc=anchor)
    for _ in range(400):
        if registrar.complete(pre=registry.regk, sn=0):
            break
        doist.recur(deeds=deeds)
        verifier.processEscrows()
    else:
        fail("the registry was not incepted")

    rules = json.loads(EXAMPLE.read_text())["r"]
    creder = credentialer.create(
        regname=registry.name,
        recp=None,
        schema=didding.DES_ALIASES_SCHEMA,
        source=None,
        rules=rules,
        data=dict(d="", dt=DT, ids=ids),
        private=False,
    )
    iss = registry.issue(said=creder.said, dt=creder.attrib["dt"])
    seal = eventing.SealEvent(iss.pre, "0", iss.said)._asdict()
    anchor = serdering.SerderKERI(raw=hab.interact(data=[seal]))
    credentialer.issue(creder, iss)
    registrar.issue(creder, iss, anchor)
    for _ in range(400):
        if credentialer.complete(said=creder.said):
            break
        doist.recur(deeds=deeds)
        verifier.processEscrows()
        rgy.processEscrows()
    else:
        fail("the credential was not issued")
    if registry.tever.vcState(vci=creder.said).et != coring.Ilks.iss:
        fail("the registry does not state the credential as issued")
    return creder


def make(out):
    out.mkdir(parents=True, exist_ok=True)
    salt = core.Salter(raw=b"0123456789abcdef").qb64
    with habbing.openHby(name="reference", salt=salt, temp=True) as hby:
        schemaing.pin_designated_aliases_schema(hby)
        hab = hby.makeHab(name="reference", icount=1, isith="1", ncount=1, nsith="1")
        rgy = credentialing.Regery(hby=hby, name="reference", temp=True)
        ids = aliases(hab.pre)
        creder = issue(hby, rgy, hab, ids)
        # A rotation after the issuance, so the stream has every kind of event of a log.
        hab.rotate()
        did = ids[0]
        generated = out / "generated"
        did_json, keri_cesr = artifacting.generate_artifacts(hby, rgy, did, meta=False, output_dir=str(generated))
        written = list(generated.rglob("did.json")) + list(generated.rglob("keri.cesr"))
        if len(written) != 2:
            fail(f"the reference wrote {written}")
        for path in written:
            (out / path.name).write_bytes(path.read_bytes())
        (out / "did.txt").write_text(did)
        (out / "ids.json").write_text(json.dumps(ids))
        print(f"the reference made {did}")
        print(f"  credential {creder.said}, {len(keri_cesr)} bytes of keri.cesr")
        print(f"  did.json: {(out / 'did.json').read_text()}")


def check(directory, did):
    did_json = json.loads((directory / "did.json").read_text())
    keri_cesr = (directory / "keri.cesr").read_bytes()
    _domain, _port, _path, aid, _query = didding.parse_did_webs(did)
    with habbing.openHby(name="reader", temp=True) as hby:
        rgy = credentialing.Regery(hby=hby, name="reader", temp=True)
        # keripy takes in every message of the stream openkeri wrote.
        resolving.save_cesr(hby=hby, rgy=rgy, kc_res=keri_cesr, aid=aid)
        kever = hby.kevers[aid]
        print(f"keripy holds the log of {aid} to sequence number {kever.sner.num}")
        # The reference reads the designated aliases from the credential in the stream.
        listed = didding.gen_designated_aliases(hby, rgy, aid)
        web = did.replace("did:webs:", "did:web:", 1)
        if sorted(listed) != sorted([did, web]):
            fail(f"the reference lists the aliases {listed}, and openkeri designated {[did, web]}")
        print(f"the reference lists the designated aliases {listed}")

        theirs = resolving.get_generated_did_doc(hby=hby, rgy=rgy, did=did, meta=False)
        ours = didding.from_did_web(json.loads(json.dumps(did_json)), meta=False)
        verified, differences = resolving.compare_did_docs(theirs, ours)
        print(f"the reference's own comparison: verified={verified}")
        for difference in differences:
            print(f"  {difference}")

        # The known differences, taken out of openkeri's document: what is left is the
        # reference's document.
        for field in ("controller", "authentication", "assertionMethod"):
            if field not in ours:
                fail(f"openkeri's did.json has no {field}")
            del ours[field]
        keri = f"did:keri:{aid}"
        if keri not in ours["alsoKnownAs"]:
            fail(f"openkeri's did.json has no alias {keri}")
        # The reference turns the id back and leaves alsoKnownAs as published: there the
        # did:webs stands where openkeri's did:webs form has the did:web.
        ours_aliases = sorted(a for a in ours["alsoKnownAs"] if a != keri)
        theirs_aliases = sorted(a for a in theirs["alsoKnownAs"] if a != web)
        if ours_aliases != theirs_aliases:
            fail(f"the aliases differ beyond the known: {ours['alsoKnownAs']} and {theirs['alsoKnownAs']}")
        ours.pop("alsoKnownAs")
        rest = dict(theirs)
        rest.pop("alsoKnownAs")
        if ours != rest:
            fail(
                "the documents differ beyond the known differences:\n"
                f"openkeri:  {json.dumps(ours)}\nreference: {json.dumps(rest)}"
            )
        if verified:
            fail("the reference took openkeri's did.json as its own: the known differences are gone, so update this exchange")
        print("the reference's document is openkeri's without the known differences")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "make":
        make(Path(sys.argv[2]))
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        check(Path(sys.argv[2]), sys.argv[3])
    else:
        fail("usage: reference_exchange.py make DIR | check DIR DID")


if __name__ == "__main__":
    main()
