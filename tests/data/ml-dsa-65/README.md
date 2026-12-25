# ML-DSA-65 vectors

Known answers for the ML-DSA-65 experiment (roadmap row K25). `tests/ml_dsa.rs` reads both
files; it is built only with the feature `ml-dsa` and `--cfg openkeri_unstable`. The values are
in hexadecimal, as in the sources. Nothing here was written by hand: each file is a part of its
source, chosen as below, with the names of the fields kept.

## `nist.json`

From NIST's ACVP server, <https://github.com/usnistgov/ACVP-Server> at commit
`3adf0837732eab0f801b387692b2db2166687208`, the files
`gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json`, parameter set
ML-DSA-65.

- `keygen`: all 25 cases of key generation (group 2). A seed and the public key it gives.
- `verify`: the 5 cases that say something of a signature with an empty context, which is the
  only kind this crate makes or accepts.
  - The one signature each of the deterministic and the hedged generator made with an empty
    context (sigGen groups 3 and 15): each verifies.
  - The one case of sigVer group 3 with an empty context, a changed signature: it is refused.
  - Two cases of sigVer group 3 that are valid under a context of their own: they are refused
    here, since this crate verifies with an empty context.

The other cases of sigGen and sigVer are not here. They sign with an expanded private key, a
context, a prehash or a precomputed `mu`, and this crate has an interface for none of those.

## `wycheproof.json`

From Project Wycheproof, <https://github.com/C2SP/wycheproof> at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, the files `testvectors_v1/mldsa_65_sign_seed_test.json`
and `testvectors_v1/mldsa_65_verify_test.json` (Apache-2.0).

- `sign`: 40 cases of signing from a seed, deterministic, with no context: every such valid case
  but 40 of the 48 flagged `ManySteps`, of which the first 8 are kept. A seed, a message and
  the signature they give.
- `keys` and `verify`: 44 cases of verifying with no context. 12 are valid. 29 are invalid
  signatures of the right size: every case of a changed signature and of a hint encoded wrongly,
  and the first cases of each other kind. 3 are of another size.

Left out: cases with a context, cases for the internal interface (`mu` with no message), the
hedged case, and cases whose key is of the wrong size, which no key code here holds.
