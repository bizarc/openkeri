"""A keripy wallet that takes over an identifier made elsewhere, after its exit rotation.

keripy's command line makes identifiers and rotates its own, and has no command for an identifier
made elsewhere. This script does the two steps that are missing, with keripy's own classes, and
leaves the rest to `kli`:

  next  NAME        makes a key and a next key in the keystore NAME, and prints the digest of the
                    next key: what the exit rotation commits to. Prints JSON: `label`, `next`.
  adopt NAME LABEL PRE ALIAS
                    makes PRE an identifier of the keystore NAME under ALIAS, signed with the keys
                    `next` made under LABEL. The keystore holds PRE's log already, with its exit
                    rotation (`kli oobi resolve` or `kli import`), and that rotation commits to
                    the digest `next` printed.

`kli rotate --alias ALIAS` then signs the next rotation, as for any identifier of the keystore.
The key the exit rotation revealed is the recovery code's, which the keystore does not hold: until
that rotation it can sign nothing else for PRE. interop/exit/README.md has the whole flow.
"""

import json
import sys

from keri.app import habbing
from keri.app.cli.common import existing
from keri.db import basing


def make_next(name):
    hby = existing.setupHby(name=name, base="", bran=None)
    try:
        verfers, digers, *_ = hby.mgr.incept(icount=1, ncount=1, transferable=True)
        print(json.dumps({"label": verfers[0].qb64, "next": digers[0].qb64}))
    finally:
        hby.close()


def adopt(name, label, pre, alias):
    hby = existing.setupHby(name=name, base="", bran=None)
    try:
        if pre not in hby.kevers:
            sys.exit(f"{name} does not hold the log of {pre}")
        kever = hby.kevers[pre]
        nxt = hby.ks.sits.get(label).nxt.pubs
        committed = [diger.qb64 for diger in kever.ndigers]
        held = [habbing.coring.Diger(ser=pub.encode()).qb64 for pub in nxt]
        if held != committed:
            sys.exit(f"{pre} commits to {committed}, not to the wallet's {held}")
        # The keys of `label` become the keys of `pre`, and `pre` an identifier of the keystore.
        hby.mgr.move(old=label, new=pre)
        hab = habbing.Hab(ks=hby.ks, db=hby.db, cf=hby.cf, mgr=hby.mgr, rtr=hby.rtr, rvy=hby.rvy,
                          kvy=hby.kvy, psr=hby.psr, name=alias, pre=pre, temp=False)
        hab.save(basing.HabitatRecord(hid=pre, name=alias))
        hby.prefixes.add(pre)
        print(json.dumps({"pre": pre, "alias": alias, "sn": kever.sner.num}))
    finally:
        hby.close()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["next", name]:
            make_next(name)
        case ["adopt", name, label, pre, alias]:
            adopt(name, label, pre, alias)
        case _:
            sys.exit(__doc__)
