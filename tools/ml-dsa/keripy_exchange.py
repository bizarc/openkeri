#!/usr/bin/env python3
"""Exchange ML-DSA-65 keys, signatures and events with keripy, for openkeri's experiment.

keripy is its development branch at the commit in requirements.in: no release of keripy has
the ML-DSA codes. Each side writes one file of the same shape, and each side checks the
other's.

    keripy_exchange.py make  FILE   keripy writes its file, for tests/ml_dsa_keripy.rs to check
    keripy_exchange.py check FILE   keripy checks the file tests/ml_dsa_keripy.rs wrote

A file holds, for fixed seeds:

    seeds      the 32-byte seeds, in hexadecimal
    message    the bytes that are signed, in hexadecimal
    key        the public key of the first seed, as a key that can rotate
    fixed      the same key under the code of one that cannot
    seed       the first seed as a primitive
    signature  the signature of the first seed over the message, as a primitive
    indexed    indexed signatures of the first seed over the message: each with its index, its
               other index (null where the code says current only) and its text
    pre        the identifier of the log
    log        the log's messages in text, each an event with its signatures: an inception on
               two ML-DSA-65 keys with a threshold of two, and a rotation to an ML-DSA-65 key
               and an Ed25519 key
"""

import json
import sys

from keri.core import coring, eventing, indexing, parsing, signing
from keri.core.coring import MtrDex
from keri.db import basing
from keri.kering import Kinds, Vrsn_1_0

SEEDS = [bytes([n]) * 32 for n in (41, 42, 43, 44, 45)]
MESSAGE = b"openkeri and keripy sign the same bytes with ML-DSA-65"
# index, other index (None: current only)
INDICES = [(0, 0), (3, 5), (1, None), (64, 64), (70, None)]
# The codes this crate writes: the shortest that holds the indices.
CODES = {(0, 0): "0G", (3, 5): "0G", (1, None): "0H", (64, 64): "3G", (70, None): "3H"}


def fail(why):
    sys.exit(f"keripy disagrees: {why}")


def lattice(seed, transferable=True):
    return signing.Signer(raw=seed, code=MtrDex.MLDSA_65_Seed, transferable=transferable)


def curve(seed):
    return signing.Signer(raw=seed, code=MtrDex.Ed25519_Seed, transferable=True)


def digest(signer):
    return coring.Diger(ser=signer.verfer.qb64b, code=MtrDex.Blake3_256).qb64


def messages():
    """keripy's log: the inception and the rotation, each with its signatures, in text."""
    first = [lattice(SEEDS[0]), lattice(SEEDS[1])]
    second = [lattice(SEEDS[2]), curve(SEEDS[3])]
    third = lattice(SEEDS[4])
    icp = eventing.incept(
        keys=[s.verfer.qb64 for s in first],
        isith="2",
        ndigs=[digest(s) for s in second],
        nsith="2",
        code=MtrDex.Blake3_256,
        version=Vrsn_1_0,
        pvrsn=Vrsn_1_0,
        kind=Kinds.json,
    )
    rot = eventing.rotate(
        pre=icp.pre,
        keys=[s.verfer.qb64 for s in second],
        dig=icp.said,
        sn=1,
        isith="2",
        ndigs=[digest(third)],
        nsith="1",
        version=Vrsn_1_0,
        pvrsn=Vrsn_1_0,
        kind=Kinds.json,
    )
    out = []
    for serder, signers in ((icp, first), (rot, second)):
        sigers = [s.sign(serder.raw, index=i) for i, s in enumerate(signers)]
        out.append(bytes(eventing.messagize(serder, sigers=sigers, gvrsn=Vrsn_1_0)).decode())
    return icp.pre, out


def make(path):
    signer = lattice(SEEDS[0])
    indexed = []
    for index, ondex in INDICES:
        if ondex is None:
            siger = signer.sign(MESSAGE, index=index, only=True)
        else:
            siger = signer.sign(MESSAGE, index=index, ondex=ondex)
        indexed.append({"index": index, "ondex": ondex, "text": siger.qb64})
    pre, log = messages()
    made = {
        "seeds": [s.hex() for s in SEEDS],
        "message": MESSAGE.hex(),
        "key": signer.verfer.qb64,
        "fixed": lattice(SEEDS[0], transferable=False).verfer.qb64,
        "seed": signer.qb64,
        "signature": signer.sign(MESSAGE).qb64,
        "indexed": indexed,
        "pre": pre,
        "log": log,
    }
    with open(path, "w") as out:
        json.dump(made, out, indent=1)
    again = lattice(SEEDS[0]).sign(MESSAGE).raw
    print("keripy's signing is", "deterministic" if again == signer.sign(MESSAGE).raw else "hedged")
    print(f"keripy wrote {path}: a key of {len(made['key'])} characters, "
          f"{len(indexed)} indexed signatures, {len(log)} events")


def check(path):
    with open(path) as source:
        theirs = json.load(source)
    if theirs["seeds"] != [s.hex() for s in SEEDS] or bytes.fromhex(theirs["message"]) != MESSAGE:
        fail("the seeds or the message are not the fixed ones")

    # The key and the seed primitive are what keripy makes from the same seed.
    signer = lattice(SEEDS[0])
    if theirs["key"] != signer.verfer.qb64:
        fail("the key that can rotate is not keripy's for the seed")
    if theirs["fixed"] != lattice(SEEDS[0], transferable=False).verfer.qb64:
        fail("the key that cannot rotate is not keripy's for the seed")
    if theirs["seed"] != signer.qb64:
        fail("the seed primitive is not keripy's")
    if signing.Signer(qb64=theirs["seed"]).verfer.qb64 != theirs["key"]:
        fail("the seed primitive does not give the key")

    # keripy reads each primitive and verifies each signature with the key it read.
    verfer = coring.Verfer(qb64=theirs["key"])
    if verfer.code != MtrDex.MLDSA_65:
        fail(f"the key's code is {verfer.code}")
    cigar = coring.Cigar(qb64=theirs["signature"])
    if cigar.code != MtrDex.MLDSA_65_Sig:
        fail(f"the signature's code is {cigar.code}")
    if not verfer.verify(sig=cigar.raw, ser=MESSAGE):
        fail("the signature does not verify")
    if verfer.verify(sig=cigar.raw, ser=MESSAGE + b"!"):
        fail("the signature verifies over other bytes")

    stated = [(e["index"], e["ondex"]) for e in theirs["indexed"]]
    if stated != INDICES:
        fail(f"the indexed signatures are of the indices {stated}")
    for entry in theirs["indexed"]:
        at = (entry["index"], entry["ondex"])
        siger = indexing.Siger(qb64=entry["text"])
        if siger.code != CODES[at]:
            fail(f"the indices {at} are under the code {siger.code}, not {CODES[at]}")
        if (siger.index, siger.ondex) != at:
            fail(f"an indexed signature of {at} reads as {(siger.index, siger.ondex)}")
        if not verfer.verify(sig=siger.raw, ser=MESSAGE):
            fail(f"the indexed signature of {at} does not verify")
        # keripy writes the same text around the signature under the same code. The code it
        # would choose itself may be another: where the two indices differ, keripy takes the
        # long code and this crate the short one, which holds both. Each reads the other's.
        if at[1] is None:
            ours = signer.sign(MESSAGE, index=at[0], only=True)
        else:
            ours = signer.sign(MESSAGE, index=at[0], ondex=at[1])
        if ours.code != siger.code:
            if at[0] == at[1] or at[1] is None:
                fail(f"keripy puts the indices {at} under {ours.code}")
            print(f"keripy read the indices {at} under {siger.code}; it writes them under {ours.code}")
        again = indexing.Siger(raw=siger.raw, code=siger.code, index=siger.index, ondex=siger.ondex)
        if again.qb64 != entry["text"]:
            fail(f"keripy writes the indexed signature of {at} differently")

    # keripy's validator takes the log: the inception, then the rotation.
    with basing.openDB(name="openkeri-ml-dsa", temp=True) as db:
        kevery = eventing.Kevery(db=db)
        for text in theirs["log"]:
            parsing.Parser(version=Vrsn_1_0).parse(
                ims=bytearray(text.encode()), kvy=kevery, version=Vrsn_1_0
            )
        kever = kevery.kevers.get(theirs["pre"])
        if kever is None:
            fail("keripy's validator did not accept the inception")
        if kever.sn != 1:
            fail(f"keripy's validator holds the log at event {kever.sn}, not 1")
        codes = [v.code for v in kever.verfers]
        if codes != [MtrDex.MLDSA_65, MtrDex.Ed25519]:
            fail(f"the keys after the rotation have the codes {codes}")
    print(f"keripy read {path}: the keys, the signature, {len(theirs['indexed'])} indexed "
          f"signatures, and a log of {len(theirs['log'])} events its validator accepted")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("make", "check"):
        sys.exit(__doc__)
    {"make": make, "check": check}[sys.argv[1]](sys.argv[2])
